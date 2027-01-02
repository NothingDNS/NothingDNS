// Package resolver implements an iterative recursive DNS resolver
// following RFC 1034 §5.3.3 (Resolver Algorithm).
package resolver

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/util"
)

// nextSecureID returns a cryptographically secure random DNS transaction ID.
func nextSecureID() (uint16, error) {
	var b [2]byte
	if _, err := cryptorand.Read(b[:]); err != nil {
		return 0, fmt.Errorf("crypto/rand unavailable for DNS transaction ID generation: %w", err)
	}
	return binary.BigEndian.Uint16(b[:]), nil
}

// Cache is the interface the resolver uses for caching.
type Cache interface {
	Get(key string) *CacheEntry
	Set(key string, msg *protocol.Message, ttl uint32)
	SetNegative(key string, rcode uint8)
	// ApplyTTLPolicy bounds record TTLs in msg to the cache's configured min/max
	// and returns the effective TTL in seconds. Mutates msg in place.
	ApplyTTLPolicy(msg *protocol.Message, ttl uint32) uint32
}

type negativeTTLCache interface {
	SetNegativeWithTTL(key string, rcode uint8, ttl uint32)
}

// namedNegativeCache and namedNegativeTTLCache are optional Cache extensions
// that retain the query name alongside a negative entry.
//
// The resolver keys negatives with cacheKey ("name:qtype"), which the cache's
// own key parser cannot decode, so without these the cached name is
// unrecoverable and operator-driven pattern invalidation silently skips every
// resolver negative. Preferred over the unnamed variants whenever the cache
// implements them.
type namedNegativeCache interface {
	SetNegativeNamed(key, name string, rcode uint8)
}

type namedNegativeTTLCache interface {
	SetNegativeWithTTLNamed(key, name string, rcode uint8, ttl uint32)
}

// negativeMessageCache is an optional Cache extension that stores the full
// negative response (Authority SOA + NSEC/NSEC3 denial proofs) instead of
// just the rcode. Without it, negative cache hits are re-synthesized as
// bare empty responses — fine for stub clients, fatal for the DNSSEC
// validator's DS lookups, which need the authenticated denial records.
type negativeMessageCache interface {
	SetNegativeMessage(key string, rcode uint8, msg *protocol.Message, ttl uint32)
}

// CacheEntry represents a cached DNS response.
type CacheEntry struct {
	Message    *protocol.Message
	IsNegative bool
	RCode      uint8
}

// Transport sends a DNS message over UDP or TCP and returns the response.
type Transport interface {
	QueryContext(ctx context.Context, msg *protocol.Message, addr string) (*protocol.Message, error)
}

// Config holds resolver configuration.
type Config struct {
	MaxDepth          int           // Maximum delegation depth (default 30)
	MaxCNAMEDepth     int           // Maximum CNAME chain length (default 16)
	Timeout           time.Duration // Per-query timeout (default 5s)
	EDNS0BufSize      uint16        // EDNS0 UDP buffer size (default 4096)
	QnameMinimization bool          // RFC 7816 QNAME minimization (default false)
	Use0x20           bool          // DNS 0x20 encoding for spoofing resistance (default false)
	Hints             []RootHint    // Custom root hints (if nil, uses IANA defaults)

	// DNSSECOK sets the EDNS0 DO bit on outgoing iterative queries so
	// authoritative servers include RRSIG/NSEC/NSEC3 records (RFC 4035
	// §3.2.1). Required when a validator consumes this resolver's answers;
	// without it every signed response arrives signature-less and validates
	// Bogus. Off by default to keep unvalidated deployments lean.
	DNSSECOK bool

	// AllowPrivateUpstream disables the SSRF filter that rejects glue and
	// NS-name resolutions pointing at RFC 1918 / loopback / link-local /
	// ULA addresses. The filter defends against malicious authoritative
	// servers redirecting queries to internal IPs (e.g. 169.254.169.254
	// cloud metadata). Default false (filter active) — only enable for
	// split-horizon or test scenarios where the operator trusts the
	// upstream chain.
	AllowPrivateUpstream bool
}

func DefaultConfig() Config {
	return Config{
		MaxDepth:      30,
		MaxCNAMEDepth: 16,
		Timeout:       5 * time.Second,
		EDNS0BufSize:  4096,
	}
}

// call represents an in-flight or completed singleflight request.
type call[T any] struct {
	result T
	err    error
	ready  chan struct{} // closed when result is ready
}

// singleflight deduplicates concurrent Resolve calls for the same (name, qtype).
type singleflight[T any] struct {
	mu     sync.Mutex
	active map[string]*call[T]
}

// Do deduplicates concurrent calls. If an identical call is already in flight,
// the caller waits and shares the result. The key should uniquely identify the
// work item (e.g., "example.com.:A").
func (sf *singleflight[T]) Do(key string, fn func() (T, error)) (result T, err error, shared bool) {
	sf.mu.Lock()
	if sf.active == nil {
		sf.active = make(map[string]*call[T])
	}
	if c, ok := sf.active[key]; ok {
		sf.mu.Unlock()
		<-c.ready
		return c.result, c.err, true // shared = true (result from another caller)
	}
	c := &call[T]{ready: make(chan struct{})}
	sf.active[key] = c
	sf.mu.Unlock()

	// Guarantee cleanup even if fn panics. Without this a panic anywhere in the
	// resolve tree (a parse panic, a nil deref, …) would unwind past close/
	// delete, leaving c.ready unclosed — every waiter on <-c.ready blocks
	// forever — and the key stuck in sf.active, so all future resolves for this
	// (name,qtype) wedge forever and leak a goroutine per query. Recover, record
	// the panic as an error for this caller and every waiter, and always close +
	// delete.
	defer func() {
		if r := recover(); r != nil {
			c.err = fmt.Errorf("resolver: panic resolving %q: %v", key, r)
			result, err, shared = c.result, c.err, false
		}
		close(c.ready)
		sf.mu.Lock()
		delete(sf.active, key)
		sf.mu.Unlock()
	}()

	c.result, c.err = fn()
	return c.result, c.err, false // shared = false (first caller)
}

// Resolver performs iterative DNS resolution starting from root servers.
type Resolver struct {
	config    Config
	cache     Cache
	transport Transport
	hints     []RootHint

	// singleflight deduplicates concurrent upstream queries for the same
	// (name, qtype) to prevent cold-cache thundering herd (VULN-069).
	sfGroup singleflight[*protocol.Message]

	// shuffleIdx provides deterministic, thread-safe shuffle for load distribution.
	// Uses atomic increment to rotate the starting point, avoiding math/rand.
	shuffleIdx uint64

	// parallel counts the running attempts that maxParallelAttempts limits.
	parallel atomic.Int32
}

// NewResolver creates a new iterative resolver.
func NewResolver(config Config, cache Cache, transport Transport) *Resolver {
	if config.MaxDepth == 0 {
		config.MaxDepth = 30
	}
	if config.MaxCNAMEDepth == 0 {
		config.MaxCNAMEDepth = 16
	}
	if config.Timeout == 0 {
		config.Timeout = 5 * time.Second
	}
	if config.EDNS0BufSize == 0 {
		config.EDNS0BufSize = 4096
	}
	hints := config.Hints
	if len(hints) == 0 {
		hints = RootHints()
	}
	hints = cloneRootHints(hints)
	config.Hints = hints
	return &Resolver{
		config:    config,
		cache:     cache,
		transport: transport,
		hints:     hints,
	}
}

func cloneRootHints(hints []RootHint) []RootHint {
	out := make([]RootHint, len(hints))
	for i, hint := range hints {
		out[i] = RootHint{
			Name: hint.Name,
			IPv4: append([]string(nil), hint.IPv4...),
			IPv6: append([]string(nil), hint.IPv6...),
		}
	}
	return out
}

// delegation holds NS names and their resolved addresses for a zone.
type delegation struct {
	nsNames []string            // NS hostnames
	addrs   map[string][]string // nsName -> IP addresses (glue or resolved)

	// F258: lastAddr is the server that produced queryDelegation's last
	// response; lame holds servers whose referral was unusable (upward or
	// out-of-bailiwick), which queryDelegation skips from then on.
	lastAddr string
	lame     map[string]bool
}

// Resolve resolves a DNS query iteratively starting from root servers.
// Implements RFC 1034 §5.3.3 resolver algorithm.
// Uses singleflight to deduplicate concurrent identical queries, preventing
// cold-cache thundering herd (VULN-069).
func (r *Resolver) Resolve(ctx context.Context, name string, qtype uint16) (*protocol.Message, error) {
	return r.resolveShared(ctx, name, qtype, 0)
}

// ResolveAtName is Resolve without following a CNAME or DNAME at name: the
// reply then holds the alias alone. The DNSSEC validator asks this way for DS
// and DNSKEY records: an alias is its answer (the name is no zone cut), and
// one that leads to an unreachable name or in a loop must not fail the signed
// names beside and below it (F1318).
func (r *Resolver) ResolveAtName(ctx context.Context, name string, qtype uint16) (*protocol.Message, error) {
	return r.resolveShared(ctx, name, qtype, noAliasChase)
}

// noAliasChase is the cnameDepth of a resolution that ends at an alias.
const noAliasChase = -1

func (r *Resolver) resolveShared(ctx context.Context, name string, qtype uint16, cnameDepth int) (*protocol.Message, error) {
	key := fmt.Sprintf("%s:%d:%d", strings.ToLower(strings.TrimSuffix(name, ".")), qtype, cnameDepth)
	msg, err, _ := r.sfGroup.Do(key, func() (*protocol.Message, error) {
		// F257: one glueless-NS lookup budget per client query, shared by
		// every nested NS-address resolution it triggers.
		return r.resolve(withGluelessBudget(ctx), name, qtype, cnameDepth)
	})
	if err != nil || msg == nil {
		return msg, err
	}
	// Return a per-caller COPY. singleflight hands the SAME *protocol.Message to
	// every coalesced caller (including the first), but the pipeline mutates the
	// result in place (Header.ID, flags, section minimization in reply()). Without
	// this copy, concurrent identical queries from different clients race on one
	// shared message and corrupt each other's transaction IDs. Copy for ALL callers
	// — copying only waiters would still race the first caller's in-place mutation
	// against the waiters' reads.
	out := msg.Copy()
	// Defense-in-depth: strip any Answer RR that a (possibly hostile)
	// authority slipped in that is neither on the CNAME/DNAME chain from the
	// query name nor the answered RRset, so unsolicited out-of-chain records
	// never reach the client. Applied to the per-caller copy only — the cached
	// entry is untouched.
	pruneAnswerToChain(out, name, qtype)
	return out, err
}

// pruneAnswerToChain removes Answer records that are not part of the resolution
// chain for (name, qtype): the queried name's RRset, the CNAME chain that leads
// to it, and the DNAME(s) whose subtree the chain passed through. Records whose
// owner is off-chain are dropped. Legitimate multi-record answers, CNAME chains,
// DNAME synthesis, and RRSIGs (owned by the name they cover) are preserved.
func pruneAnswerToChain(msg *protocol.Message, qname string, qtype uint16) {
	if msg == nil || len(msg.Answers) == 0 {
		return
	}
	norm := func(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }

	// 1. Build the set of valid owner names by walking the CNAME chain from
	// qname. Bounded by the number of answers to avoid loops.
	chain := map[string]bool{norm(qname): true}
	current := norm(qname)
	for range msg.Answers {
		var next string
		for _, rr := range msg.Answers {
			if rr == nil || rr.Name == nil || rr.Type != protocol.TypeCNAME {
				continue
			}
			if norm(rr.Name.String()) != current {
				continue
			}
			if cn, ok := rr.Data.(*protocol.RDataCNAME); ok && cn.CName != nil {
				next = norm(cn.CName.String())
			}
		}
		if next == "" || chain[next] {
			break
		}
		chain[next] = true
		current = next
	}

	// A DNAME legitimately owns an ancestor of a chain name (it synthesizes the
	// CNAMEs we followed), so keep DNAMEs (and their RRSIGs) whose owner is a
	// suffix of a chain name.
	ancestorOfChain := func(owner string) bool {
		for name := range chain {
			if name == owner || strings.HasSuffix(name, "."+owner) {
				return true
			}
		}
		return false
	}

	kept := make([]*protocol.ResourceRecord, 0, len(msg.Answers))
	for _, rr := range msg.Answers {
		if rr == nil || rr.Name == nil {
			continue
		}
		owner := norm(rr.Name.String())
		// F543: the RRSIG over a kept DNAME is kept with it (a validator
		// cannot authenticate the DNAME without it).
		isDNAME := rr.Type == protocol.TypeDNAME || isRRSIGCovering(rr, protocol.TypeDNAME, rr.Name)
		if chain[owner] || (isDNAME && ancestorOfChain(owner)) {
			kept = append(kept, rr)
		}
	}
	if len(kept) != len(msg.Answers) {
		msg.Answers = kept
	}
}

func (r *Resolver) resolve(ctx context.Context, name string, qtype uint16, cnameDepth int) (*protocol.Message, error) {
	if cnameDepth > r.config.MaxCNAMEDepth {
		return nil, fmt.Errorf("resolver: CNAME chain too deep (%d)", cnameDepth)
	}

	// Check cache first
	if r.cache != nil {
		key := cacheKey(name, qtype)
		if entry := r.cache.Get(key); entry != nil {
			if entry.IsNegative {
				// Serve the stored negative message when available — it
				// carries the SOA and NSEC/NSEC3 denial proofs (COPY: the
				// caller mutates and Releases its response). Fall back to a
				// bare synthesized rcode-only response for legacy entries.
				if entry.Message != nil {
					resp := entry.Message.Copy()
					resp.Header.Flags.QR = true
					resp.Header.Flags.RA = true
					resp.Header.Flags.RCODE = entry.RCode
					return resp, nil
				}
				resp := protocol.NewMessage(protocol.Header{
					Flags: protocol.Flags{QR: true, RA: true, RCODE: entry.RCode},
				})
				q, _ := protocol.NewQuestion(name, qtype, protocol.ClassIN)
				resp.AddQuestion(q)
				return resp, nil
			}
			if entry.Message != nil {
				// Return a COPY: the caller (pipeline) hands this message to
				// reply(), which mutates it in place (header ID/flags, section
				// minimization). entry.Message is the shared cached object, so
				// serving it directly would corrupt the cache for all clients.
				resp := entry.Message.Copy()
				// F545: the cache holds the authoritative reply as received,
				// before any CNAME/DNAME was chased — chase it again so a hit
				// never ends the chain at a dangling alias.
				if out, chased, err := r.chaseAlias(ctx, name, qtype, cnameDepth, resp); chased {
					return out, err
				}
				return resp, nil
			}
		}
	}

	// Start with root hints
	deleg := &delegation{
		addrs: make(map[string][]string),
	}
	for _, h := range r.hints {
		deleg.nsNames = append(deleg.nsNames, h.Name)
		var all []string
		for _, ip := range h.IPv4 {
			all = append(all, withPort(ip, "53"))
		}
		for _, ip := range h.IPv6 {
			all = append(all, withPort(ip, "53"))
		}
		deleg.addrs[h.Name] = all
	}

	// Track the known zone cut for QNAME minimization (RFC 7816).
	// Starts at "." (root) and narrows as we follow referrals.
	currentZoneCut := "."
	minimise, minimised := r.config.QnameMinimization, 0

	for depth := 0; depth < r.config.MaxDepth; depth++ {
		// Determine query name and type for this iteration.
		qName := name
		qTypeToSend := qtype
		if minimise && minimised < maxMinimisedQueries {
			minName := minimizedName(name, currentZoneCut)
			if !isMinimizedTarget(minName, name) {
				// We haven't reached the target zone yet — query for
				// the minimized name with type NS to discover the next
				// delegation without revealing the full query name.
				qName = minName
				qTypeToSend = protocol.TypeNS
				minimised++
			}
		}

		resp, err := r.queryDelegation(ctx, qName, qTypeToSend, deleg)
		if err != nil {
			// F424: a cancelled/expired caller context is not an upstream
			// failure — report it instead of spinning to a synthesized SERVFAIL.
			if cerr := ctx.Err(); cerr != nil {
				return nil, cerr
			}
			continue // try was exhausted, fail below
		}

		// F422/F423: an error rcode (SERVFAIL, REFUSED, ...), a negative
		// answer without AA, or an empty NOERROR with neither SOA nor NS
		// comes from a server that is not (properly) authoritative here.
		// Mark it lame and try the delegation's next server; never accept
		// or cache its answer. SERVFAIL once every server is lame.
		if isLameResponse(resp) {
			// Some servers fail an NS query for a name that is no zone cut,
			// yet answer for the names below it: ask for the full name before
			// giving them up (RFC 9156 §3, F1320).
			if qName != name {
				minimise = false
				continue
			}
			if !markLame(deleg) {
				return servfail(name, qtype), nil
			}
			continue
		}

		// If we sent a minimized NS query and got an answer (not a
		// referral), it means the server is authoritative for that
		// zone. Cache the NS records and re-query with the full name + original type.
		if qName != name {
			if isAnswer(resp) || isNODATA(resp) {
				depth-- // no delegation followed; maxMinimisedQueries bounds these (F1319)
			}
			if isAnswer(resp) {
				// Cache the response - it contains valid NS records for this zone
				r.cacheResponse(qName, protocol.TypeNS, resp, currentZoneCut)
				// Update the zone cut and re-query with full name
				currentZoneCut = qName
				continue
			}
			if isNODATA(resp) {
				// RFC 7816 §3: NODATA for an intermediate minimized name only
				// proves the name exists with no NS RRset (empty non-terminals
				// are common). It says nothing about the full query name, so
				// step one label deeper instead of answering NODATA.
				currentZoneCut = qName
				continue
			}
			if isNXDomain(resp) {
				// RFC 8020: NXDOMAIN for an ancestor proves nothing exists
				// below it. Terminate, but answer for the client's question,
				// not the minimized probe's. Rewrite the question BEFORE
				// caching — the negative cache stores the whole message now,
				// and a cached probe-name question would be replayed to
				// every later client of (name, qtype).
				if q, qerr := protocol.NewQuestion(name, qtype, protocol.ClassIN); qerr == nil {
					resp.Questions = nil
					resp.AddQuestion(q)
				}
				r.cacheNegative(name, qtype, resp.Header.Flags.RCODE, resp)
				resp.Header.Flags.RA = true
				return resp, nil
			}
		}

		switch {
		case isAnswer(resp):
			// Got authoritative answer
			r.cacheResponse(name, qtype, resp, currentZoneCut)

			// Chase a DNAME/CNAME at the query name (RFC 6672, RFC 1034 §4.3.2).
			if out, chased, err := r.chaseAlias(ctx, name, qtype, cnameDepth, resp); chased {
				return out, err
			}

			// Ensure RA bit is set (we are a recursive resolver)
			resp.Header.Flags.RA = true
			return resp, nil

		case isNXDomain(resp) || isNODATA(resp):
			r.cacheNegative(name, qtype, resp.Header.Flags.RCODE, resp)
			resp.Header.Flags.RA = true
			return resp, nil

		case isReferral(resp):
			// Follow delegation. extractDelegation bailiwick-filters NS records
			// against currentZoneCut and returns the narrowed zone cut.
			newDeleg, newZoneCut := r.extractDelegation(resp, currentZoneCut)
			// F259: a referral that does not move the zone cut closer to
			// the query name (sideways/self referral) is a loop — lame too.
			notCloser := strings.EqualFold(strings.TrimSuffix(newZoneCut, "."), strings.TrimSuffix(currentZoneCut, "."))
			if newDeleg == nil || len(newDeleg.nsNames) == 0 || notCloser {
				// No usable (in-bailiwick) NS records: this server is lame
				// (e.g. an upward referral). Try the delegation's other
				// servers; SERVFAIL once every one of them is lame.
				if !markLame(deleg) {
					return servfail(name, qtype), nil
				}
				continue
			}

			// Resolve NS names that don't have glue
			r.resolveNSAddresses(ctx, newDeleg)

			// If no NS addresses could be resolved, try next server in current delegation
			if !hasAnyAddress(newDeleg) {
				continue
			}

			// Advance only after the referral is usable. Otherwise the next
			// server in the current delegation would be judged against a child
			// cut that this resolver never actually reached.
			currentZoneCut = newZoneCut
			deleg = newDeleg
			continue

		default:
			// Unreachable: isLameResponse filtered everything else.
			continue
		}
	}

	if cerr := ctx.Err(); cerr != nil {
		return nil, cerr // F424
	}
	return servfail(name, qtype), nil
}

// maxMinimisedQueries bounds the minimised queries of one resolution; after
// them the full name is sent (RFC 9156 §2.3, MAX_MINIMISE_COUNT). A name with
// many labels, such as an IPv6 reverse name, is then still resolved.
const maxMinimisedQueries = 10

// chaseAlias follows a DNAME (RFC 6672) or CNAME (RFC 1034 §4.3.2) that resp
// carries for the query name and assembles the client answer: the alias
// records (with their RRSIGs) prepended to the target's answer, under the
// TARGET's rcode, Authority and Additional sections — the rcode of the last
// name in the chain and its SOA/NSEC/NSEC3 denial proof (RFC 2308 §2.1,
// RFC 6604, RFC 4035 §3.1.3). chased is false when resp needs no chasing
// (qtype CNAME, no alias at the query name, noAliasChase); resp is then untouched.
// When chased, resp is consumed (released or reused) and must not be used.
func (r *Resolver) chaseAlias(ctx context.Context, name string, qtype uint16, cnameDepth int, resp *protocol.Message) (*protocol.Message, bool, error) {
	// Only a CNAME query ends at a CNAME (RFC 1034 §3.6.2). A DNAME query is
	// answered by a DNAME at the name itself, which neither lookup below
	// takes for an alias, and follows an alias otherwise (F1314).
	if qtype == protocol.TypeCNAME || cnameDepth == noAliasChase || len(resp.Answers) == 0 {
		return nil, false, nil
	}

	// DNAME takes precedence over CNAME per RFC 6672 §2.1.
	if dname := findDNAME(resp.Answers, name); dname.found {
		// Deep-copy the DNAME, the RRSIGs covering it (F543: a validator
		// needs them to authenticate the DNAME) and the Questions out of
		// the pooled response before releasing it: findDNAME returns a
		// pointer into resp's backing array, and Release recycles the
		// records, their names and rdata.
		alias := []*protocol.ResourceRecord{dname.dnameRR.Copy()}
		for _, rr := range resp.Answers {
			if isRRSIGCovering(rr, protocol.TypeDNAME, dname.dnameRR.Name) {
				alias = append(alias, rr.Copy())
			}
		}
		responseID := resp.Header.ID
		respQuestions := make([]*protocol.Question, 0, len(resp.Questions))
		for _, q := range resp.Questions {
			if q != nil {
				respQuestions = append(respQuestions, q.Copy())
			}
		}
		resp.Release()

		// Synthesize a CNAME from the DNAME and chase it.
		cnameName, _ := protocol.ParseName(dname.synthTarget)
		qnameParsed, _ := protocol.ParseName(name)
		alias = append(alias, &protocol.ResourceRecord{
			Name:  qnameParsed,
			Type:  protocol.TypeCNAME,
			Class: protocol.ClassIN,
			TTL:   alias[0].TTL,
			Data:  &protocol.RDataCNAME{CName: cnameName},
		})

		target, err := r.resolve(ctx, dname.synthTarget, qtype, cnameDepth+1)
		if err != nil {
			return nil, true, err
		}
		// F542: keep the target's rcode and Authority (NXDOMAIN/NODATA SOA
		// and denial proof), exactly as the CNAME path below does.
		// F572: the target answer may repeat records already carried.
		target.Answers = dedupeRRs(append(alias, target.Answers...))
		target.Header.ID = responseID
		target.Header.Flags.RA = true
		target.Questions = respQuestions
		target.Header.QDCount = uint16(len(respQuestions))
		return target, true, nil
	}

	cname := findCNAME(resp.Answers, name)
	if cname == "" {
		return nil, false, nil
	}
	// Save the CNAME records (and their RRSIGs) before chasing.
	cnameAnswers := resp.Answers

	target, err := r.resolve(ctx, cname, qtype, cnameDepth+1)
	if err != nil {
		id := resp.Header.ID
		resp.Release()
		if cerr := ctx.Err(); cerr != nil {
			return nil, true, cerr // F424: not a dangling-CNAME NOERROR
		}
		// F544: the chain could not be completed (e.g. longer than
		// MaxCNAMEDepth). A CNAME-only NOERROR would assert the name
		// exists with no data of qtype; the honest answer is SERVFAIL.
		out := servfail(name, qtype)
		out.Header.ID = id
		return out, true, nil
	}

	// Merge: prepend CNAME records to the target's answer section
	merged := make([]*protocol.ResourceRecord, 0, len(cnameAnswers)+len(target.Answers))
	merged = append(merged, cnameAnswers...)
	merged = append(merged, target.Answers...)
	// F572: an authoritative reply that already carried the in-zone target
	// RRset (RFC 1034 §4.3.2 step 3a) would otherwise repeat every target
	// record (and RRSIG) once per in-zone hop; RFC 2181 §5 forbids
	// duplicate RRs in an RRset.
	target.Answers = dedupeRRs(merged)
	if proof := wildcardAliasProof(resp); len(proof) > 0 {
		target.Authorities = dedupeRRs(append(target.Authorities, proof...))
	}
	// The target's answer belongs to the original client's question.
	target.Header.ID = resp.Header.ID
	target.Questions = nil
	target.Header.QDCount = 0
	for _, q := range resp.Questions {
		if q != nil {
			target.AddQuestion(q.Copy())
		}
	}
	return target, true, nil
}

// wildcardAliasProof returns the NSEC/NSEC3 records (and their RRSIGs) of a
// reply whose alias was expanded from a wildcard, and nothing otherwise. They
// prove that the query name itself does not exist, without which a validator
// must reject the expansion (RFC 4035 §3.1.3.3, §5.3.4); the target's
// Authority section cannot replace them (F1315).
func wildcardAliasProof(resp *protocol.Message) []*protocol.ResourceRecord {
	expanded := false
	for _, rr := range resp.Answers {
		if rr == nil || rr.Name == nil || rr.Type != protocol.TypeRRSIG {
			continue
		}
		sig, ok := rr.Data.(*protocol.RDataRRSIG)
		if !ok || sig == nil {
			continue
		}
		names := rr.Name.LabelsSlice()
		if len(names) > 0 && names[0] == "*" {
			names = names[1:] // RFC 4034 §3.1.3
		}
		if int(sig.Labels) < len(names) {
			expanded = true
			break
		}
	}
	if !expanded {
		return nil
	}
	var proof []*protocol.ResourceRecord
	for _, rr := range resp.Authorities {
		if rr == nil || rr.Name == nil {
			continue
		}
		if rr.Type == protocol.TypeNSEC || rr.Type == protocol.TypeNSEC3 ||
			isRRSIGCovering(rr, protocol.TypeNSEC, rr.Name) || isRRSIGCovering(rr, protocol.TypeNSEC3, rr.Name) {
			proof = append(proof, rr)
		}
	}
	return proof
}

// dedupeRRs removes exact duplicate records (same owner name compared
// case-insensitively, type, class and RDATA wire bytes; RFC 2181 §5), keeping
// the first occurrence and the original order. TTL is not part of identity.
// Records that differ in any RDATA byte (distinct addresses, RRSIGs with a
// different key tag/algorithm/signature) are kept; a record whose RDATA cannot
// be packed is always kept. rrs is filtered in place.
func dedupeRRs(rrs []*protocol.ResourceRecord) []*protocol.ResourceRecord {
	if len(rrs) < 2 {
		return rrs
	}
	seen := make(map[string]struct{}, len(rrs))
	buf := make([]byte, 4096)
	out := rrs[:0]
	for _, rr := range rrs {
		if rr == nil || rr.Name == nil || isNilRData(rr.Data) {
			out = append(out, rr)
			continue
		}
		n, err := rr.Data.Pack(buf, 0)
		if errors.Is(err, protocol.ErrBufferTooSmall) {
			buf = make([]byte, 65535)
			n, err = rr.Data.Pack(buf, 0)
		}
		if err != nil {
			out = append(out, rr)
			continue
		}
		var hdr [4]byte
		binary.BigEndian.PutUint16(hdr[0:], rr.Type)
		binary.BigEndian.PutUint16(hdr[2:], rr.Class)
		key := strings.ToLower(strings.TrimSuffix(rr.Name.String(), ".")) + "\x00" + string(hdr[:]) + string(buf[:n])
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, rr)
	}
	for i := len(out); i < len(rrs); i++ {
		rrs[i] = nil
	}
	return out
}

// isNilRData reports whether d is nil or a typed-nil pointer.
func isNilRData(d protocol.RData) bool {
	if d == nil {
		return true
	}
	v := reflect.ValueOf(d)
	return v.Kind() == reflect.Pointer && v.IsNil()
}

// isRRSIGCovering reports whether rr is an RRSIG over the (owner, covered)
// RRset; owner comparison is case-insensitive (RFC 4343).
func isRRSIGCovering(rr *protocol.ResourceRecord, covered uint16, owner *protocol.Name) bool {
	if rr == nil || rr.Type != protocol.TypeRRSIG || rr.Name == nil || owner == nil {
		return false
	}
	sig, ok := rr.Data.(*protocol.RDataRRSIG)
	if !ok || sig == nil || sig.TypeCovered != covered {
		return false
	}
	return strings.EqualFold(strings.TrimSuffix(rr.Name.String(), "."), strings.TrimSuffix(owner.String(), "."))
}

// markLame marks the server that produced deleg's last response as lame for
// this delegation and reports whether any non-lame server remains.
func markLame(deleg *delegation) bool {
	if deleg.lame == nil {
		deleg.lame = make(map[string]bool)
	}
	deleg.lame[deleg.lastAddr] = true
	return hasUsableAddress(deleg)
}

// isLameResponse reports whether resp is unusable as an answer from a server
// of the current delegation (F422/F423): any rcode other than NOERROR or
// NXDOMAIN; a negative answer (NXDOMAIN or NODATA) without the AA bit, which
// only an authoritative server may give (RFC 1035 §4.1.1, RFC 2308 §2); or a
// NOERROR reply that is neither an answer, a NODATA (SOA) nor a referral (NS).
func isLameResponse(resp *protocol.Message) bool {
	switch resp.Header.Flags.RCODE {
	case protocol.RcodeSuccess:
		if isAnswer(resp) || isReferral(resp) {
			return false
		}
		if isNODATA(resp) {
			return !resp.Header.Flags.AA
		}
		return true
	case protocol.RcodeNameError:
		return !resp.Header.Flags.AA
	default:
		return true
	}
}

// nsAttemptDelay is how long a nameserver may take before the delegation's next
// one is asked as well: half a second with the default timeout of 5.
func nsAttemptDelay(timeout time.Duration) time.Duration {
	return max(timeout/10, 200*time.Millisecond)
}

// maxParallelAttempts is how many nameservers may be asked beside another one
// at the same time, over all resolutions. The first attempt of each is always
// allowed. Without a limit, many queries for a zone with ten silent addresses
// opened 30,000 sockets.
const maxParallelAttempts = 2048

// queryDelegation sends a non-recursive query to the nameservers of the
// delegation until one responds with a usable answer: to the next one as soon
// as an attempt fails, or beside it once nsAttemptDelay has passed. Waiting for
// a silent server to time out used up the budget of the whole resolution, so
// the working servers of the zone were never asked (F1029).
func (r *Resolver) queryDelegation(ctx context.Context, name string, qtype uint16, deleg *delegation) (*protocol.Message, error) {
	// Collect all available addresses
	var addrs []string
	for _, nsName := range deleg.nsNames {
		for _, a := range deleg.addrs[nsName] {
			if !deleg.lame[a] {
				addrs = append(addrs, a)
			}
		}
	}

	// Rotate the slice for load distribution using atomic counter.
	// This is deterministic (not random) and thread-safe without math/rand.
	if len(addrs) > 0 {
		n := uint64(len(addrs))
		start := atomic.AddUint64(&r.shuffleIdx, 1) % n
		rotated := make([]string, len(addrs))
		copy(rotated, addrs[start:])
		copy(rotated[n-start:], addrs[:start])
		addrs = rotated
	}

	type attempt struct {
		addr string
		resp *protocol.Message
		err  error
	}
	done := make(chan attempt, len(addrs))
	qctx, cancel := context.WithCancel(ctx)
	next, running := 0, 0
	start := func() {
		if next == len(addrs) || ctx.Err() != nil {
			return
		}
		beside := running > 0
		if beside && r.parallel.Add(1) > maxParallelAttempts {
			r.parallel.Add(-1)
			return // tried again after the next delay or failure
		}
		addr := addrs[next]
		next++
		running++
		go func() {
			a := attempt{addr: addr, err: fmt.Errorf("resolver: query to %s panicked", addr)}
			defer func() {
				// The caller's recover does not cover this goroutine.
				if p := recover(); p != nil {
					a.err = fmt.Errorf("resolver: panic querying %s: %v", addr, p)
				}
				if beside {
					r.parallel.Add(-1)
				}
				done <- a
			}()
			a.resp, a.err = r.askNameserver(qctx, name, qtype, addr)
		}()
	}
	defer func() {
		cancel()
		if running > 0 {
			go func(n int) {
				for range n {
					if a := <-done; a.resp != nil {
						a.resp.Release()
					}
				}
			}(running)
		}
	}()

	delay := nsAttemptDelay(r.config.Timeout)
	timer := time.NewTimer(delay)
	defer timer.Stop()
	var lastErr error
	start()
	for running > 0 {
		select {
		case <-timer.C:
			start()
			timer.Reset(delay)
		case a := <-done:
			running--
			if a.err == nil {
				deleg.lastAddr = a.addr
				return a.resp, nil
			}
			lastErr = a.err
			start()
			timer.Reset(delay)
		}
	}
	if lastErr == nil {
		lastErr = ctx.Err()
	}
	if lastErr == nil {
		lastErr = errors.New("no usable address")
	}

	return nil, fmt.Errorf("resolver: all nameservers failed for %s %s: %w",
		name, protocol.TypeString(qtype), lastErr)
}

// askNameserver sends one query of queryDelegation to addr.
func (r *Resolver) askNameserver(ctx context.Context, name string, qtype uint16, addr string) (*protocol.Message, error) {
	// Apply 0x20 encoding: randomize case of the query name per attempt
	queryName := name
	if r.config.Use0x20 {
		queryName = Encode0x20(name)
	}
	ctx, cancel := context.WithTimeout(ctx, r.config.Timeout)
	defer cancel()
	resp, err := r.sendQuery(ctx, queryName, qtype, addr)
	if err != nil {
		return nil, err
	}
	// Verify 0x20 encoding: response must echo the exact query name
	if r.config.Use0x20 && !verify0x20Response(queryName, resp) {
		resp.Release()
		return nil, fmt.Errorf("resolver: 0x20 verification failed from %s", addr)
	}
	return resp, nil
}

// sendQuery builds and sends a non-recursive query (RD=0) to addr.
func (r *Resolver) sendQuery(ctx context.Context, name string, qtype uint16, addr string) (*protocol.Message, error) {
	q, err := protocol.NewQuestion(name, qtype, protocol.ClassIN)
	if err != nil {
		return nil, err
	}

	id, err := nextSecureID()
	if err != nil {
		return nil, err
	}

	msg := &protocol.Message{
		Header: protocol.Header{
			ID:    id,
			Flags: protocol.Flags{RD: false}, // Non-recursive — iterative query
		},
		Questions: []*protocol.Question{q},
	}

	// Add EDNS0 (DO bit per config so validators receive RRSIGs)
	msg.SetEDNS0(r.config.EDNS0BufSize, r.config.DNSSECOK)

	resp, err := r.transport.QueryContext(ctx, msg, addr)
	if err != nil {
		return nil, err
	}
	if resp == nil {
		return nil, fmt.Errorf("resolver: nil response from %s", addr)
	}

	// Verify the response TXID matches what we sent — prevents spoofed
	// responses from reaching higher layers (including DNSSEC validation).
	// No ID=0 exemption: a blind spoofer could simply always answer with 0.
	if resp.Header.ID != id {
		resp.Release()
		return nil, fmt.Errorf("resolver: TXID mismatch from %s", addr)
	}

	// Handle referral with TC bit — re-query over TCP (handled by transport)
	if resp.Header.Flags.TC {
		return resp, nil
	}

	return resp, nil
}

// inBailiwick reports whether name is equal to zone or a subdomain of zone.
// Comparison is case-insensitive and trailing-dot-insensitive. A zone of
// "" or "." is treated as the root and matches any name.
//
// Used to defend against Kaminsky-class cache poisoning (VULN-039): records
// received from an authoritative server must be within that server's zone cut
// before they are cached or used for further resolution.
func inBailiwick(name, zone string) bool {
	zone = strings.ToLower(strings.TrimSuffix(zone, "."))
	if zone == "" {
		return true // root zone contains everything
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if name == zone {
		return true
	}
	return strings.HasSuffix(name, "."+zone)
}

// extractDelegation extracts NS records and glue A/AAAA from a referral response,
// filtered against the querier's current zone cut. Only records whose owner is
// in-bailiwick of zoneCut are accepted.
//
// Returns the delegation and the derived new zone cut (the owner of the first
// accepted NS record). If no NS records were accepted, newZoneCut == zoneCut.
func (r *Resolver) extractDelegation(resp *protocol.Message, zoneCut string) (*delegation, string) {
	deleg := &delegation{
		addrs: make(map[string][]string),
	}
	newZoneCut := zoneCut

	// Extract NS names from Authority section. Reject NS records whose owner
	// is outside the current zone cut — e.g., a .com server cannot delegate
	// .net, and must not be allowed to redirect resolution to an attacker.
	nsOwners := make(map[string]bool) // the delegated zones we accepted
	for _, rr := range resp.Authorities {
		owner, ok := rrOwnerName(rr)
		if !ok {
			continue
		}
		if rr.Type != protocol.TypeNS {
			continue
		}
		if !inBailiwick(owner, zoneCut) {
			continue
		}
		ns, ok := rr.Data.(*protocol.RDataNS)
		if !ok || ns == nil || ns.NSDName == nil {
			continue
		}
		// Canonicalise the NS target name to lowercase, PRESERVING the trailing
		// dot so it matches the delegation map's existing key form (the root-hints
		// path keys deleg.addrs by the full dotted h.Name too). DNS names are
		// case-insensitive (RFC 4343 §4), and every consumer
		// (queryDelegation / resolveNSAddresses / hasAnyAddress) looks an address
		// up by these nsNames entries. Previously the raw-case NSDName went into
		// nsNames while the address was stored under the raw-case owner, so a
		// referral whose NS target and its glue differed only in case passed the
		// nsTargets gate (which lowercases) and was then dropped as "no address",
		// SERVFAILing a delegation that carried perfectly valid glue.
		nsName := strings.ToLower(ns.NSDName.String())
		if !containsString(deleg.nsNames, nsName) {
			deleg.nsNames = append(deleg.nsNames, nsName)
		}
		nsOwners[strings.ToLower(strings.TrimSuffix(owner, "."))] = true
		if newZoneCut == zoneCut {
			newZoneCut = owner
		}
	}

	// Build the set of NS target names we'll accept glue for.
	nsTargets := make(map[string]bool, len(deleg.nsNames))
	for _, n := range deleg.nsNames {
		nsTargets[strings.ToLower(strings.TrimSuffix(n, "."))] = true
	}

	// Extract glue (A/AAAA in Additional). To be accepted, glue must be:
	//   1. In-bailiwick of the querier's current zone cut (server authority bound).
	//   2. For a name actually listed as an NS target above (no drive-by records).
	for _, rr := range resp.Additionals {
		owner, ok := rrOwnerName(rr)
		if !ok {
			continue
		}
		if !inBailiwick(owner, zoneCut) {
			continue
		}
		// The nsTargets set is keyed dot-stripped, so the gate uses that form.
		ownerKey := strings.ToLower(strings.TrimSuffix(owner, "."))
		if !nsTargets[ownerKey] {
			continue
		}
		// Store under the same canonical form used for nsNames above (lowercase,
		// trailing dot preserved) so consumers that look an address up by an
		// nsNames entry find it regardless of the case the server used.
		addrsKey := strings.ToLower(owner)

		switch rr.Type {
		case protocol.TypeA:
			if a, ok := rr.Data.(*protocol.RDataA); ok {
				if a == nil {
					continue
				}
				ip := net.IP(a.Address[:])
				if !r.config.AllowPrivateUpstream && isDisallowedUpstreamIP(ip) {
					continue
				}
				deleg.addrs[addrsKey] = append(deleg.addrs[addrsKey], withPort(ip.String(), "53"))
			}
		case protocol.TypeAAAA:
			if a, ok := rr.Data.(*protocol.RDataAAAA); ok {
				if a == nil {
					continue
				}
				ip := net.IP(a.Address[:])
				if !r.config.AllowPrivateUpstream && isDisallowedUpstreamIP(ip) {
					continue
				}
				deleg.addrs[addrsKey] = append(deleg.addrs[addrsKey], withPort(ip.String(), "53"))
			}
		}
	}

	return deleg, newZoneCut
}

// resolveNSAddresses resolves A/AAAA for NS names that lack glue.
func (r *Resolver) resolveNSAddresses(ctx context.Context, deleg *delegation) {
	type nsResult struct {
		name  string
		addrs []string
	}

	var wg sync.WaitGroup
	resultCh := make(chan nsResult, len(deleg.nsNames))

	launched := 0
	for _, nsName := range deleg.nsNames {
		if len(deleg.addrs[nsName]) > 0 {
			continue // Has glue already
		}
		// F257 (NXNSAttack): a referral may list any number of glueless NS
		// names, each costing a full resolution — cap the fan-out per
		// referral and per client query.
		if launched >= maxGluelessNSPerReferral || !takeGluelessBudget(ctx) {
			break
		}
		launched++

		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			addrs := r.lookupNSAddresses(ctx, name)
			if len(addrs) > 0 {
				resultCh <- nsResult{name: name, addrs: addrs}
			}
		}(nsName)
	}

	// Wait with context cancellation support
	wg.Wait()
	close(resultCh)

	for result := range resultCh {
		deleg.addrs[result.name] = result.addrs
	}
}

// nsRecursionKey carries how many nested NS-address resolutions deep we are,
// so resolving a glueless nameserver (which may itself be glueless) cannot
// recurse without bound. maxNSRecursion caps the chain.
type nsRecursionKey struct{}

const maxNSRecursion = 4

// maxGluelessNSPerReferral caps how many glueless NS names one referral may
// trigger lookups for (BIND's CVE-2020-8616 limit), and
// maxGluelessNSPerQuery caps them across a whole client query, including
// referral retries and nested NS-address resolutions (NXNSAttack).
const (
	maxGluelessNSPerReferral = 5
	maxGluelessNSPerQuery    = 32
)

type gluelessBudgetKey struct{}

// withGluelessBudget attaches a fresh per-query glueless-NS lookup budget to
// ctx unless one is already present.
func withGluelessBudget(ctx context.Context) context.Context {
	if _, ok := ctx.Value(gluelessBudgetKey{}).(*atomic.Int32); ok {
		return ctx
	}
	b := new(atomic.Int32)
	b.Store(maxGluelessNSPerQuery)
	return context.WithValue(ctx, gluelessBudgetKey{}, b)
}

// takeGluelessBudget consumes one glueless-NS lookup from ctx's budget and
// reports whether it was available. A ctx without a budget is unbounded.
func takeGluelessBudget(ctx context.Context) bool {
	b, ok := ctx.Value(gluelessBudgetKey{}).(*atomic.Int32)
	if !ok {
		return true
	}
	return b.Add(-1) >= 0
}

func nsRecursionDepth(ctx context.Context) int {
	if d, ok := ctx.Value(nsRecursionKey{}).(int); ok {
		return d
	}
	return 0
}

// collectUpstreamAddrs extracts usable A/AAAA upstream addresses from the
// answer chain for name, applying the private-IP filter. Records owned by an
// unrelated name are never nameserver addresses for this lookup.
func (r *Resolver) collectUpstreamAddrs(answers []*protocol.ResourceRecord, name string, qtype uint16) []string {
	norm := func(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }
	chain := map[string]bool{norm(name): true}
	current := norm(name)
	for range answers {
		var next string
		for _, rr := range answers {
			if rr == nil || rr.Name == nil || rr.Type != protocol.TypeCNAME || norm(rr.Name.String()) != current {
				continue
			}
			if cname, ok := rr.Data.(*protocol.RDataCNAME); ok && cname != nil && cname.CName != nil {
				next = norm(cname.CName.String())
			}
		}
		if next == "" || chain[next] {
			break
		}
		chain[next] = true
		current = next
	}

	var addrs []string
	for _, rr := range answers {
		if rr == nil || rr.Name == nil || !chain[norm(rr.Name.String())] || rr.Type != qtype {
			continue
		}
		var ip net.IP
		switch a := rr.Data.(type) {
		case *protocol.RDataA:
			if a == nil {
				continue
			}
			ip = net.IP(a.Address[:])
		case *protocol.RDataAAAA:
			if a == nil {
				continue
			}
			ip = net.IP(a.Address[:])
		default:
			continue
		}
		if !r.config.AllowPrivateUpstream && isDisallowedUpstreamIP(ip) {
			continue
		}
		addrs = append(addrs, withPort(ip.String(), "53"))
	}
	return addrs
}

// lookupNSAddresses resolves A and AAAA records for an NS name. It first checks
// the cache, and on a miss recursively resolves the name through the resolver
// itself (depth-bounded) — without this, out-of-bailiwick glueless nameservers
// could never be reached cold-cache and most domains would SERVFAIL.
func (r *Resolver) lookupNSAddresses(ctx context.Context, nsName string) []string {
	var addrs []string

	// Try A record
	if aKey := cacheKey(nsName, protocol.TypeA); r.cache != nil {
		if entry := r.cache.Get(aKey); entry != nil && !entry.IsNegative && entry.Message != nil {
			addrs = append(addrs, r.collectUpstreamAddrs(entry.Message.Answers, nsName, protocol.TypeA)...)
		}
	}

	// Try AAAA record
	if aaaaKey := cacheKey(nsName, protocol.TypeAAAA); r.cache != nil {
		if entry := r.cache.Get(aaaaKey); entry != nil && !entry.IsNegative && entry.Message != nil {
			addrs = append(addrs, r.collectUpstreamAddrs(entry.Message.Answers, nsName, protocol.TypeAAAA)...)
		}
	}

	// Cache miss: recursively resolve the nameserver's own address. This is the
	// path that reaches out-of-bailiwick glueless NS. Bound the recursion so a
	// chain (or cycle) of glueless delegations can't run away.
	if len(addrs) == 0 {
		if d := nsRecursionDepth(ctx); d < maxNSRecursion {
			childCtx := context.WithValue(ctx, nsRecursionKey{}, d+1)
			for _, qt := range []uint16{protocol.TypeA, protocol.TypeAAAA} {
				resp, err := r.resolve(childCtx, nsName, qt, 0)
				if err != nil || resp == nil {
					continue
				}
				addrs = append(addrs, r.collectUpstreamAddrs(resp.Answers, nsName, qt)...)
			}
		}
	}

	return addrs
}

// cacheResponse stores a successful response in the cache. The primary entry
// is keyed by (name, qtype) — this is the caller's own query, always safe to
// cache. Side-record entries (individual A/AAAA records from the Answer section
// keyed by their own owner) are only cached when the record is in-bailiwick of
// zoneCut, to prevent Kaminsky-class cache poisoning (VULN-039): without this
// filter, an authoritative server for foo.example could return an Answer for
// www.victim-bank.com and have it accepted as authoritative for victim-bank.
func (r *Resolver) cacheResponse(name string, qtype uint16, msg *protocol.Message, zoneCut string) {
	if r.cache == nil {
		return
	}

	// Use minimum TTL from answer section. A record with TTL 0 may only be
	// used for the transaction in progress (RFC 1035 §3.2.1), so it makes the
	// whole answer uncacheable: the minimum is then 0, not "unset". The 300s
	// default applies only when the answer section holds no records at all.
	ttl := uint32(0)
	seen := false
	for _, rr := range msg.Answers {
		if rr == nil {
			continue
		}
		if !seen || rr.TTL < ttl {
			ttl = rr.TTL
		}
		seen = true
	}
	if !seen {
		ttl = 300 // Default 5 minutes
	}

	key := cacheKey(name, qtype)
	// Clamp record TTLs in msg to the cache's configured min/max bounds so the
	// upstream publisher's TTL does not exceed what this server intends to hold
	// the response. ApplyTTLPolicy mutates msg in place; Cache.Set deep-copies,
	// so the clamped message is what gets stored and served on cache hits.
	// Without this, an upstream with max_ttl=3600 returning TTL=999999 would
	// have downstream resolvers hold the entry for 11 days while this server
	// refreshes hourly.
	ttl = r.cache.ApplyTTLPolicy(msg, ttl)
	r.cache.Set(key, msg, ttl)

	// Cache individual A/AAAA records by their owner name for later NS-address
	// lookups — but only for records in-bailiwick of the serving zone. A record
	// whose owner falls outside zoneCut was not within the answering server's
	// authority and must not be trusted for any other name.
	//
	// We must NOT store the original `msg` under (owner, A/AAAA) because the
	// message's question section is still for `name`, not `owner`. When the
	// handler later replies from this cached entry the response carries a
	// question section that disagrees with what the client actually asked
	// (RFC 1035 §4.1.1) — a real bug for clients that strict-match. Build a
	// synthesized per-owner message instead, containing just the matching
	// answer records and a correct question section.
	for _, rr := range msg.Answers {
		owner, ok := rrOwnerName(rr)
		if !ok {
			continue
		}
		switch rr.Type {
		case protocol.TypeA, protocol.TypeAAAA:
		default:
			continue
		}
		// Never synthesize over the entry just stored for the query itself:
		// cacheKey(owner, rr.Type) == cacheKey(name, qtype) would OVERWRITE
		// the full response cached above with an A/AAAA-only skeleton —
		// dropping RRSIGs (every later cache hit turns Bogus under
		// validation), the AA/AD flags, and any CNAME context.
		if rr.Type == qtype && strings.EqualFold(owner, name) {
			continue
		}
		if !inBailiwick(owner, zoneCut) {
			continue
		}
		switch rr.Type {
		case protocol.TypeA:
			if a, ok := rr.Data.(*protocol.RDataA); ok && a != nil {
				if synth := synthesizeSideRecord(owner, protocol.TypeA, msg); synth != nil {
					r.cache.Set(cacheKey(owner, protocol.TypeA), synth, ttl)
				}
			}
		case protocol.TypeAAAA:
			if a, ok := rr.Data.(*protocol.RDataAAAA); ok && a != nil {
				if synth := synthesizeSideRecord(owner, protocol.TypeAAAA, msg); synth != nil {
					r.cache.Set(cacheKey(owner, protocol.TypeAAAA), synth, ttl)
				}
			}
		}
	}
}

// synthesizeSideRecord builds a per-owner DNS response carrying only
// the A/AAAA records matching (owner, qtype) from `src`, plus a
// question section for that exact (owner, qtype). Returns nil if no
// matching record is present. Used by cacheResponse to avoid cross-
// contaminating the cache with messages whose question section
// disagrees with the cache key.
func synthesizeSideRecord(owner string, qtype uint16, src *protocol.Message) *protocol.Message {
	qname, err := protocol.ParseName(owner)
	if err != nil {
		return nil
	}
	resp := &protocol.Message{
		Header: protocol.Header{
			Flags: protocol.NewResponseFlags(protocol.RcodeSuccess),
		},
		Questions: []*protocol.Question{
			{Name: qname, QType: qtype, QClass: protocol.ClassIN},
		},
	}
	resp.Header.Flags.QR = true
	resp.Header.Flags.RA = true
	var sigs []*protocol.ResourceRecord
	for _, rr := range src.Answers {
		ownerName, ok := rrOwnerName(rr)
		if !ok {
			continue
		}
		if !strings.EqualFold(ownerName, owner) {
			continue
		}
		// F573: keep the RRSIGs over this RRset — a later cache hit for
		// (owner, qtype) must carry them like a cold resolution does.
		if isRRSIGCovering(rr, qtype, rr.Name) {
			sigs = append(sigs, rr)
			continue
		}
		if rr.Type != qtype {
			continue
		}
		switch qtype {
		case protocol.TypeA:
			a, ok := rr.Data.(*protocol.RDataA)
			if !ok || a == nil {
				continue
			}
		case protocol.TypeAAAA:
			a, ok := rr.Data.(*protocol.RDataAAAA)
			if !ok || a == nil {
				continue
			}
		default:
			continue
		}
		resp.Answers = append(resp.Answers, rr)
	}
	if len(resp.Answers) == 0 {
		return nil
	}
	resp.Answers = append(resp.Answers, sigs...)
	resp.Header.QDCount = uint16(len(resp.Questions))
	resp.Header.ANCount = uint16(len(resp.Answers))
	return resp
}

func rrOwnerName(rr *protocol.ResourceRecord) (string, bool) {
	if rr == nil || rr.Name == nil {
		return "", false
	}
	return rr.Name.String(), true
}

// cacheNegative stores a negative (NXDOMAIN/NODATA) cache entry.
func (r *Resolver) cacheNegative(name string, qtype uint16, rcode uint8, msgs ...*protocol.Message) {
	if r.cache == nil {
		return
	}
	key := cacheKey(name, qtype)
	var msg *protocol.Message
	if len(msgs) > 0 {
		msg = msgs[0]
	}
	ttl, hasTTL := negativeTTLFromAuthority(msg)
	// A SOA that makes the negative TTL 0 (RFC 2308 §5: min(SOA TTL, SOA
	// MINIMUM)) forbids caching it (RFC 1035 §3.2.1). The cache reads a 0 TTL
	// as "no SOA, use negative_ttl", so storing it would cache the answer for
	// the very lifetime the authority ruled out.
	if hasTTL && ttl == 0 {
		return
	}
	// Prefer storing the whole message: the Authority section carries the
	// SOA and NSEC/NSEC3+RRSIG denial proofs a validator needs when this
	// negative is served back (chain building fetches DS through this
	// cache; a proof-less NODATA there means Bogus).
	if msg != nil {
		if c, ok := r.cache.(negativeMessageCache); ok {
			c.SetNegativeMessage(key, rcode, msg, ttl)
			return
		}
	}
	if hasTTL {
		if c, ok := r.cache.(namedNegativeTTLCache); ok {
			c.SetNegativeWithTTLNamed(key, name, rcode, ttl)
			return
		}
		if c, ok := r.cache.(negativeTTLCache); ok {
			c.SetNegativeWithTTL(key, rcode, ttl)
			return
		}
	}
	if c, ok := r.cache.(namedNegativeCache); ok {
		c.SetNegativeNamed(key, name, rcode)
		return
	}
	r.cache.SetNegative(key, rcode)
}

func negativeTTLFromAuthority(msg *protocol.Message) (uint32, bool) {
	if msg == nil {
		return 0, false
	}
	for _, rr := range msg.Authorities {
		if rr == nil {
			continue
		}
		soa, ok := rr.Data.(*protocol.RDataSOA)
		if !ok || soa == nil {
			continue
		}
		ttl := rr.TTL
		if soa.Minimum < ttl {
			ttl = soa.Minimum
		}
		return ttl, true
	}
	return 0, false
}

// --- Response classification helpers ---

// isAnswer returns true if the response contains answers (AA=1 or direct answer).
func isAnswer(msg *protocol.Message) bool {
	return msg.Header.Flags.RCODE == protocol.RcodeSuccess && len(msg.Answers) > 0
}

// isNXDomain returns true for NXDOMAIN responses.
func isNXDomain(msg *protocol.Message) bool {
	return msg.Header.Flags.RCODE == protocol.RcodeNameError
}

// isNODATA returns true for authoritative NOERROR responses proving that the
// queried name exists but has no records of the requested type.
func isNODATA(msg *protocol.Message) bool {
	if msg.Header.Flags.RCODE != protocol.RcodeSuccess || len(msg.Answers) > 0 {
		return false
	}
	for _, rr := range msg.Authorities {
		if rr == nil {
			continue
		}
		if rr.Type == protocol.TypeSOA {
			return true
		}
	}
	return false
}

// isReferral returns true if the response is a referral (NS in Authority, AA=0, no answers).
func isReferral(msg *protocol.Message) bool {
	if len(msg.Answers) > 0 {
		return false
	}
	// A referral typically has NS in Authority section and no AA bit
	for _, rr := range msg.Authorities {
		if rr == nil {
			continue
		}
		if rr.Type == protocol.TypeNS {
			return true
		}
		// SOA in Authority means negative response, not referral
		if rr.Type == protocol.TypeSOA {
			return false
		}
	}
	return false
}

// findCNAME returns the CNAME target if the answer section contains a CNAME
// for the given name. Only CNAME records whose owner matches the queried
// name qualify (case-insensitive per RFC 4343, trailing-dot-tolerant): an
// answer section may legitimately carry CNAMEs for other names (multi-name
// answers, additional data, hostile injection), and following one of those
// would chase an off-chain target. RFC 1034 §4.3.2 requires following the
// CNAME RRset owned by the queried name, and nothing else.
func findCNAME(answers []*protocol.ResourceRecord, name string) string {
	norm := func(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }
	want := norm(name)
	for _, rr := range answers {
		if rr == nil {
			continue
		}
		if rr.Type != protocol.TypeCNAME {
			continue
		}
		owner, ok := rrOwnerName(rr)
		if !ok {
			continue
		}
		if norm(owner) != want {
			continue
		}
		if cname, ok := rr.Data.(*protocol.RDataCNAME); ok && cname != nil && cname.CName != nil {
			return cname.CName.String()
		}
	}
	return ""
}

// dnameResult holds the result of finding a DNAME that applies to a query name.
type dnameResult struct {
	// dnameRR is the DNAME resource record found.
	dnameRR *protocol.ResourceRecord
	// synthTarget is the synthesized CNAME target name.
	synthTarget string
	// found is true if a DNAME was found.
	found bool
}

// findDNAME searches the answer section for a DNAME record whose owner is a
// suffix of the given name and returns the synthesized CNAME target per RFC 6672.
// For example, if name="foo.example.com." and a DNAME "example.com. DNAME bar.example.net."
// exists, the synthesized target is "foo.bar.example.net.".
func findDNAME(answers []*protocol.ResourceRecord, name string) dnameResult {
	// Normalize name for suffix comparison
	nameLower := strings.ToLower(name)

	for _, rr := range answers {
		dnameOwner, ok := rrOwnerName(rr)
		if !ok {
			continue
		}
		if rr.Type != protocol.TypeDNAME {
			continue
		}
		dnameData, ok := rr.Data.(*protocol.RDataDNAME)
		if !ok || dnameData == nil || dnameData.DName == nil {
			continue
		}

		// The DNAME owner must be an ancestor of the query name, not just a
		// byte suffix: "notexample.com." must not match "example.com.".
		dnameOwner = strings.ToLower(dnameOwner)
		if nameLower == dnameOwner || !inBailiwick(nameLower, dnameOwner) {
			continue
		}

		// Synthesize CNAME target: replace the DNAME owner suffix with the target
		dnameTarget := strings.ToLower(dnameData.DName.String())
		synthTarget := strings.TrimSuffix(nameLower, dnameOwner) + dnameTarget
		return dnameResult{
			dnameRR:     rr,
			synthTarget: synthTarget,
			found:       true,
		}
	}
	return dnameResult{}
}

// hasAnyAddress returns true if any NS name in the delegation has at least one address.
func hasAnyAddress(deleg *delegation) bool {
	for _, nsName := range deleg.nsNames {
		if len(deleg.addrs[nsName]) > 0 {
			return true
		}
	}
	return false
}

// hasUsableAddress reports whether deleg has any address not marked lame.
func hasUsableAddress(deleg *delegation) bool {
	for _, nsName := range deleg.nsNames {
		for _, a := range deleg.addrs[nsName] {
			if !deleg.lame[a] {
				return true
			}
		}
	}
	return false
}

// servfail returns a SERVFAIL response for the given query.
func servfail(name string, qtype uint16) *protocol.Message {
	q, _ := protocol.NewQuestion(name, qtype, protocol.ClassIN)
	msg := &protocol.Message{
		Header: protocol.Header{
			Flags: protocol.Flags{QR: true, RA: true, RCODE: protocol.RcodeServerFailure},
		},
		Questions: []*protocol.Question{q},
	}
	return msg
}

// cacheKey produces a cache key for name+qtype.
// Uses strings.Builder instead of fmt.Sprintf for efficiency.
func cacheKey(name string, qtype uint16) string {
	name = strings.ToLower(name)
	var b strings.Builder
	b.Grow(len(name) + 1 + 10)
	b.WriteString(name)
	b.WriteByte(':')
	b.WriteString(strconv.FormatUint(uint64(qtype), 10))
	return b.String()
}

// containsString checks if s is in the slice.
func containsString(slice []string, s string) bool {
	for _, v := range slice {
		if v == s {
			return true
		}
	}
	return false
}

// withPort ensures addr has the given port appended (host:port format).
func withPort(addr, port string) string {
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	return net.JoinHostPort(addr, port)
}

// disallowedUpstreamNets enumerates IP ranges that an upstream authoritative
// server must never redirect us toward via glue or NS-name resolution. A
// malicious zone could otherwise return e.g. "ns1.attacker.example A
// 169.254.169.254" and turn this resolver into an SSRF probe of the
// operator's internal network or cloud metadata endpoints.
var disallowedUpstreamNets = func() []*net.IPNet {
	cidrs := []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
		"192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
		"224.0.0.0/4", "240.0.0.0/4",
		"::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
		"64:ff9b::/96", "2001:db8::/32",
	}
	nets := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		if _, n, err := net.ParseCIDR(c); err == nil {
			nets = append(nets, n)
		}
	}
	return nets
}()

// isDisallowedUpstreamIP reports whether ip is in a range we refuse to query
// as an upstream nameserver. Callers must drop such addresses, not fall back.
func isDisallowedUpstreamIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	for _, n := range disallowedUpstreamNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// StdioTransport sends DNS queries over UDP with TCP fallback.
// This is the default transport for the resolver.
type StdioTransport struct {
	dialer *net.Dialer
}

// NewStdioTransport creates a transport that queries DNS servers directly.
func NewStdioTransport(timeout time.Duration) *StdioTransport {
	return &StdioTransport{
		dialer: &net.Dialer{Timeout: timeout},
	}
}

// QueryContext sends a DNS message to addr (host:port) and returns the response.
// Tries UDP first, falls back to TCP on truncation or error.
func (t *StdioTransport) QueryContext(ctx context.Context, msg *protocol.Message, addr string) (*protocol.Message, error) {
	// Ensure port is present
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = addr + ":53"
	}

	// Try UDP first
	resp, err := t.queryUDP(ctx, msg, addr)
	if err != nil {
		if ctx.Err() != nil {
			return nil, err // no time left, or another server has answered
		}
		// Fall back to TCP
		return t.queryTCP(ctx, msg, addr)
	}

	// If truncated, re-query over TCP
	if resp.Header.Flags.TC {
		return t.queryTCP(ctx, msg, addr)
	}

	return resp, nil
}

func (t *StdioTransport) queryUDP(ctx context.Context, msg *protocol.Message, addr string) (*protocol.Message, error) {
	buf := make([]byte, 512)
	n, err := msg.Pack(buf)
	if err != nil {
		return nil, fmt.Errorf("resolver: pack UDP: %w", err)
	}

	conn, err := t.dialer.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(t.dialer.Timeout)
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	// Ends a read when the query is cancelled before its deadline.
	defer context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })()

	if _, err := writePacket(conn, buf[:n]); err != nil {
		return nil, fmt.Errorf("resolver: UDP write: %w", err)
	}

	// Read buffer size honors the EDNS0 bufsize we advertised in the
	// outgoing query (OPT.Class). If we asked the server for 4096 we
	// must be ready to receive 4096; if a future caller dials this
	// transport with a larger configured EDNS0BufSize the read here
	// would otherwise truncate at 4096 and reject every full-size
	// response. Fallback: hard floor at 4096 so very small or absent
	// OPT classes still leave room for typical responses.
	recvBufSize := 4096
	if opt := msg.GetOPT(); opt != nil && int(opt.Class) > recvBufSize {
		recvBufSize = int(opt.Class)
	}
	recvBuf := make([]byte, recvBufSize)
	rn, err := conn.Read(recvBuf)
	if err != nil {
		return nil, fmt.Errorf("resolver: UDP read: %w", err)
	}

	resp, err := protocol.UnpackMessage(recvBuf[:rn])
	if err != nil {
		return nil, fmt.Errorf("resolver: UDP unpack: %w", err)
	}

	// Match response ID
	if resp.Header.ID != msg.Header.ID {
		resp.Release()
		return nil, fmt.Errorf("resolver: UDP ID mismatch")
	}
	// F699: a reflected query (QR=0) is not an answer.
	if !resp.Header.Flags.QR {
		resp.Release()
		return nil, fmt.Errorf("resolver: UDP response QR bit not set")
	}
	// The response must answer the question we asked. Matching only the
	// transaction ID lets a buggy/malicious nameserver in the delegation chain
	// return data for a DIFFERENT name/type that would be cached under the
	// queried key (cache-poisoning defense-in-depth).
	if !questionMatches(msg, resp) {
		// UnpackMessage returns a pooled *Message; must release to avoid leak.
		resp.Release()
		return nil, fmt.Errorf("resolver: UDP response question mismatch")
	}

	return resp, nil
}

func (t *StdioTransport) queryTCP(ctx context.Context, msg *protocol.Message, addr string) (*protocol.Message, error) {
	buf := make([]byte, 65535)
	n, err := msg.Pack(buf)
	if err != nil {
		return nil, fmt.Errorf("resolver: pack TCP: %w", err)
	}

	conn, err := t.dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(t.dialer.Timeout)
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	// Ends a read when the query is cancelled before its deadline.
	defer context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })()

	// 2-byte length prefix
	lenBuf := make([]byte, 2)
	protocol.PutUint16(lenBuf, uint16(n))
	frame := make([]byte, 2+n)
	copy(frame, lenBuf)
	copy(frame[2:], buf[:n])
	if err := util.WriteFull(conn, frame); err != nil {
		return nil, fmt.Errorf("resolver: TCP write: %w", err)
	}

	// Read length prefix
	if err := readFull(conn, lenBuf); err != nil {
		return nil, fmt.Errorf("resolver: TCP read length: %w", err)
	}
	respLen := int(protocol.Uint16(lenBuf))

	recvBuf := make([]byte, respLen)
	if err := readFull(conn, recvBuf); err != nil {
		return nil, fmt.Errorf("resolver: TCP read body: %w", err)
	}

	resp, err := protocol.UnpackMessage(recvBuf)
	if err != nil {
		return nil, fmt.Errorf("resolver: TCP unpack: %w", err)
	}

	if resp.Header.ID != msg.Header.ID {
		resp.Release()
		return nil, fmt.Errorf("resolver: TCP ID mismatch")
	}
	if !resp.Header.Flags.QR {
		resp.Release()
		return nil, fmt.Errorf("resolver: TCP response QR bit not set")
	}
	if !questionMatches(msg, resp) {
		resp.Release()
		return nil, fmt.Errorf("resolver: TCP response question mismatch")
	}

	return resp, nil
}

// questionMatches reports whether the response echoes the query's question
// (name case-insensitively per RFC 4343, type and class exactly). A response
// that doesn't answer the asked question must be dropped — see the call sites.
func questionMatches(query, resp *protocol.Message) bool {
	if query == nil || resp == nil || len(query.Questions) == 0 || len(resp.Questions) == 0 {
		return false
	}
	q, a := query.Questions[0], resp.Questions[0]
	if q == nil || a == nil || q.Name == nil || a.Name == nil {
		return false
	}
	if q.QType != a.QType || q.QClass != a.QClass {
		return false
	}
	return strings.EqualFold(
		strings.TrimSuffix(q.Name.String(), "."),
		strings.TrimSuffix(a.Name.String(), "."),
	)
}

// readFull reads exactly len(buf) bytes.
func readFull(conn net.Conn, buf []byte) error {
	got := 0
	for got < len(buf) {
		n, err := conn.Read(buf[got:])
		got += n
		if err != nil {
			return err
		}
	}
	return nil
}

func writePacket(conn net.Conn, data []byte) (int, error) {
	n, err := conn.Write(data)
	if err != nil {
		return n, err
	}
	if n != len(data) {
		return n, io.ErrShortWrite
	}
	return n, nil
}

// LogTransport wraps a Transport and logs queries.
type LogTransport struct {
	inner  Transport
	logger *log.Logger
}

// NewLogTransport creates a logging transport wrapper.
func NewLogTransport(inner Transport, logger *log.Logger) *LogTransport {
	return &LogTransport{inner: inner, logger: logger}
}

// QueryContext logs and forwards to the inner transport.
func (t *LogTransport) QueryContext(ctx context.Context, msg *protocol.Message, addr string) (*protocol.Message, error) {
	if t.logger != nil && len(msg.Questions) > 0 {
		q := msg.Questions[0]
		t.logger.Printf("resolver: query %s %s @%s", q.Name, protocol.TypeString(q.QType), addr)
	}
	resp, err := t.inner.QueryContext(ctx, msg, addr)
	if t.logger != nil {
		if err != nil {
			t.logger.Printf("resolver: error from %s: %v", addr, err)
		} else if resp != nil {
			t.logger.Printf("resolver: response rcode=%s ans=%d auth=%d add=%d",
				protocol.RcodeString(int(resp.Header.Flags.RCODE)),
				len(resp.Answers), len(resp.Authorities), len(resp.Additionals))
		}
	}
	return resp, err
}
