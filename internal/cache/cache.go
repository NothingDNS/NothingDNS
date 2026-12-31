package cache

import (
	"hash/maphash"
	"math"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nothingdns/nothingdns/internal/protocol"
)

// Entry represents a cached DNS response.
type Entry struct {
	// Query key
	Key string

	// QName is the query name this entry was cached under, retained so that
	// pattern invalidation keeps working when the key alone cannot yield a
	// domain. Two cases need it: MakeKey substitutes a keyed hash for names
	// longer than maxKeyNameLen, and the resolver keys entries as
	// "name:qtype", which the pipe-based ExtractQueryInfo cannot parse.
	// Empty when the caller supplied no name; entryDomain then falls back to
	// the message question and finally to parsing the key.
	QName string

	// Response message
	Message *protocol.Message

	// Response code (for negative caching)
	RCode uint8

	// TTL information
	TTL        uint32    // Original TTL from record
	ExpireTime time.Time // When this entry expires
	insertedAt time.Time // When this entry was cached (for age-based TTL decrement on serve)

	// Prefetch tracking
	CanPrefetch bool      // Whether this entry can be prefetched
	PrefetchDue time.Time // When prefetch should occur

	// Entry type
	IsNegative bool // True for NXDOMAIN/NODATA entries
	IsStale    bool // True when serving a stale entry (RFC 8767)

	// authoritative marks an answer built from this server's own zone data
	// (SetAuthoritative). Such entries are keyed by zone generation, so they
	// are never persisted, prefetched or served stale.
	authoritative bool

	// touched is set atomically by Get on first access so that the very
	// first cache hit always promotes the entry to MRU. Subsequent hits use
	// probabilistic promotion (see Cache.Get).
	touched uint32

	// prefetchFired is flipped to 1 by Get the first time it triggers an
	// async prefetch for this entry (RFC-style cache refresh). Keeps us
	// from firing the same prefetch multiple times per entry as hits
	// continue to arrive in the PrefetchDue → ExpireTime window.
	prefetchFired uint32

	// Intrusive LRU list pointers (front = most recent, back = least recent)
	prev *Entry
	next *Entry
}

// IsExpired returns true if the entry has expired.
func (e *Entry) IsExpired(now time.Time) bool {
	if e == nil {
		return true
	}
	return !now.Before(e.ExpireTime)
}

// ShouldPrefetch returns true if prefetch is due for this entry.
func (e *Entry) ShouldPrefetch(now time.Time) bool {
	if e == nil || !e.CanPrefetch || e.IsNegative {
		return false
	}
	return !now.Before(e.PrefetchDue)
}

func staleDeadlineReached(now time.Time, entry *Entry, grace time.Duration) bool {
	if entry == nil {
		return true
	}
	return !now.Before(entry.ExpireTime.Add(grace))
}

// RemainingTTL returns the remaining TTL for this entry in seconds.
func (e *Entry) RemainingTTL(now time.Time) uint32 {
	if e.IsExpired(now) {
		return 0
	}
	return remainingSecondsUint32(e.ExpireTime.Sub(now))
}

// AgeAdjustedMessage returns a deep copy of the entry's cached message with
// every resource-record TTL decremented by the entry's age (RFC 1035 §4.1.3 /
// RFC 2181 §5.2): a cache MUST serve a record with its remaining TTL, not the
// value it was stored with. Serving the original TTL lets downstream caches
// hold the record for close to double its authoritative lifetime and keeps a
// rotated/failover record alive long past when the authority intended it to
// expire. TTLs floor at 1 second (never below, so a still-valid entry is never
// served as TTL 0 "do not cache"). The cached entry itself is never mutated.
// Returns nil if the entry or its message is nil.
func (e *Entry) AgeAdjustedMessage(now time.Time) *protocol.Message {
	if e == nil || e.Message == nil {
		return nil
	}
	msg := e.Message.Copy()
	if e.insertedAt.IsZero() {
		return msg
	}
	ageSeconds := int64(now.Sub(e.insertedAt) / time.Second)
	if ageSeconds <= 0 {
		return msg
	}
	decrementMessageTTLs(msg, ageSeconds)
	return msg
}

// decrementMessageTTLs reduces every RR TTL in msg (Answers/Authority/
// Additional, skipping the OPT pseudo-record) by ageSeconds, flooring at 1.
func decrementMessageTTLs(msg *protocol.Message, ageSeconds int64) {
	if msg == nil {
		return
	}
	adjust := func(rrs []*protocol.ResourceRecord) {
		for _, rr := range rrs {
			if rr == nil || rr.Type == protocol.TypeOPT {
				continue
			}
			remaining := int64(rr.TTL) - ageSeconds
			if remaining < 1 {
				remaining = 1
			}
			rr.TTL = uint32(remaining)
		}
	}
	adjust(msg.Answers)
	adjust(msg.Authorities)
	adjust(msg.Additionals)
}

// clampMessageTTLs caps every RR TTL in msg (Answers/Authority/Additional,
// skipping the OPT pseudo-record) at maxTTL. Used for stale serving: RFC 8767
// §4 requires stale data to go out with a short TTL (30s recommended) so
// downstream caches re-check quickly once the authority recovers — serving
// the original (possibly hours-long) TTLs would pin stale data downstream.
func clampMessageTTLs(msg *protocol.Message, maxTTL uint32) {
	if msg == nil {
		return
	}
	clamp := func(rrs []*protocol.ResourceRecord) {
		for _, rr := range rrs {
			if rr == nil || rr.Type == protocol.TypeOPT {
				continue
			}
			if rr.TTL > maxTTL {
				rr.TTL = maxTTL
			}
		}
	}
	clamp(msg.Answers)
	clamp(msg.Authorities)
	clamp(msg.Additionals)
}

func remainingSecondsUint32(remaining time.Duration) uint32 {
	seconds := int64(remaining / time.Second)
	if seconds <= 0 {
		return 0
	}
	if seconds > int64(^uint32(0)) {
		return ^uint32(0)
	}
	return uint32(seconds)
}

// Stats tracks cache statistics. Numeric counters are accessed atomically.
type Stats struct {
	Hits        uint64
	Misses      uint64
	Evictions   uint64
	Expirations uint64
	StaleServed uint64
	Size        int
	Capacity    int
}

// HitRate returns the cache hit rate as a percentage.
func (s *Stats) HitRate() float64 {
	total := s.Hits + s.Misses
	if total == 0 {
		return 0
	}
	return float64(s.Hits) / float64(total) * 100
}

// HitRatio returns the cache hit ratio (alias for HitRate).
func (s *Stats) HitRatio() float64 {
	return s.HitRate()
}

// numShards is the number of independent cache shards. A power of two so
// shard selection reduces to a bitmask. 16 is a sweet spot: enough to
// distribute contention across many cores without bloating per-shard
// metadata or under-utilising small caches.
const numShards = 16

const shardMask uint64 = numShards - 1

// lruPromoteMask gates probabilistic LRU promotion on cache hits. With mask
// 0x0F roughly 1-in-16 hits acquire the write lock to call moveToFront; the
// other 15 stay under RLock and return without serializing on the shard.
// The first hit on each entry always promotes (see Cache.Get) so freshly
// cached items still reach MRU exactly once before sampling kicks in.
const lruPromoteMask uint64 = 0x0F

// shardSeed randomises shard distribution per process; defends against
// adversarial keys engineered to all collide in one shard.
var shardSeed = maphash.MakeSeed()

// cacheShard holds a subset of the cache's entries protected by its own
// RWMutex. Sharding spreads contention across numShards independent locks
// so different keys do not serialise on a single global mutex.
type cacheShard struct {
	mu       sync.RWMutex
	entries  map[string]*Entry
	lruFront *Entry
	lruBack  *Entry
	capacity int

	// Per-shard stat counters; summed by Cache.Stats. Keeping them local to
	// the shard avoids cross-shard cache-line bouncing on every hit.
	hits        uint64
	misses      uint64
	evictions   uint64
	expirations uint64
	staleServed uint64
}

type cacheClock interface {
	Now() time.Time
}

type realCacheClock struct{}

func (realCacheClock) Now() time.Time {
	return time.Now()
}

// Cache is a sharded, thread-safe DNS cache with LRU eviction per shard.
type Cache struct {
	shards [numShards]cacheShard
	clock  cacheClock

	// insertMu serializes capacity-bearing inserts and runtime capacity
	// changes. Reads and removals remain fully sharded.
	insertMu sync.Mutex

	// Configuration snapshot. Reads are lock-free via the atomic pointer;
	// UpdateConfig swaps in a fresh immutable copy (serialised via cfgMu), so
	// hot-reload never races with in-flight Get/Set calls.
	cfgMu sync.Mutex
	cfg   atomic.Pointer[Config]

	// Callbacks
	callbackMu        sync.Mutex
	prefetchFunc      func(key string, qtype uint16)
	prefetchEntryFunc func(key string, qtype uint16, entry *Entry)
	invalidateFunc    func(key string)
}

// shardOf returns the shard responsible for the given key.
func (c *Cache) shardOf(key string) *cacheShard {
	return &c.shards[maphash.String(shardSeed, key)&shardMask]
}

func (c *Cache) now() time.Time {
	if c == nil || c.clock == nil {
		return time.Now()
	}
	return c.clock.Now()
}

func (c *Cache) setClockForTest(clock cacheClock) {
	c.clock = clock
}

// Config holds cache configuration.
type Config struct {
	Disabled          bool // cache.enabled: false; nothing is stored (F983)
	Capacity          int
	MinTTL            time.Duration
	MaxTTL            time.Duration
	DefaultTTL        time.Duration
	NegativeTTL       time.Duration
	PrefetchEnabled   bool
	PrefetchThreshold time.Duration
	ServeStale        bool          // RFC 8767: serve stale entries when upstream fails
	StaleGrace        time.Duration // How long past expiry to keep stale entries
}

// DefaultConfig returns the default cache configuration.
func DefaultConfig() Config {
	return Config{
		Capacity:          10000,
		MinTTL:            5 * time.Second,
		MaxTTL:            24 * time.Hour,
		DefaultTTL:        5 * time.Minute,
		NegativeTTL:       60 * time.Second,
		PrefetchEnabled:   false,
		PrefetchThreshold: 60 * time.Second,
		ServeStale:        false,
		StaleGrace:        24 * time.Hour, // RFC 8767 recommends at least 1-3 days
	}
}

// New creates a new sharded DNS cache with the given configuration.
func New(config Config) *Cache {
	c := &Cache{clock: realCacheClock{}}
	cfg := config
	c.cfg.Store(&cfg)

	perShard := perShardCapacity(config.Capacity)
	for i := range c.shards {
		c.shards[i].entries = newShardEntries(perShard)
		c.shards[i].capacity = perShard
	}
	return c
}

// perShardCapacity gives every shard room to cache its keys. The rounded-up
// local capacities are an eviction-distribution aid; Cache.trimToCapacity
// enforces the exact configured global bound.
func perShardCapacity(total int) int {
	per := total / numShards
	if total%numShards > 0 {
		per++
	}
	return max(per, 1)
}

// newShardEntries makes the map of a shard. The capacity is only a limit: the
// map reserves room for a small part of a large one and grows with its entries.
func newShardEntries(capacity int) map[string]*Entry {
	return make(map[string]*Entry, min(capacity, 1024))
}

// keyNameHashSeed seeds the per-process maphash used by MakeKey for
// long names. M-2: the earlier implementation used a fixed Java-style
// polynomial hash (h = h*31 + byte, misleadingly named crc32Hash).
// That hash is trivially collidable — the well-known "Aa" / "BB"
// 2-byte collision generalises by padding both with the same suffix,
// so an attacker who controlled or guessed a victim name longer than
// maxKeyNameLen could craft a second name that hashed to the same
// cache key. Result: poisoning the victim name's cached response
// with the attacker's RDATA.
//
// maphash.MakeSeed returns a process-random seed, so collision
// search has to be redone against a runtime the attacker can't
// observe — and Go's underlying hash (currently an AES-based PRF on
// AES-NI hosts, otherwise a wyhash variant) is keyed and not
// computationally feasible to invert per-process.
var keyNameHashSeed = maphash.MakeSeed()

// MakeKey creates a cache key from query name, type, and DNSSEC DO bit.
// VULN-060: DO bit included so DNSSEC and plain responses don't share cache entries.
//
// SECURITY: Domain names longer than maxKeyNameLen are hashed to prevent
// cache key DoS attacks where an attacker floods the cache with unique
// long domain names. The hash is keyed (see keyNameHashSeed) so
// adversarial-collision attacks can't be precomputed.
func MakeKey(name string, qtype uint16, doBit bool) string {
	const maxKeyNameLen = 128 // Maximum domain name length before hashing

	var b strings.Builder
	b.Grow(len(name) + 1 + 6 + 1 + 1)

	if len(name) > maxKeyNameLen {
		// RFC 1035 §2.3.3 case-fold while hashing so "Example.com…"
		// and "example.com…" hit the same cache entry, matching the
		// short-name path below.
		//
		// Wire-parsed names cap at 255 bytes, but MakeKey is also reached
		// with names that never went through wire validation (zone-file
		// records, CNAME targets, API-supplied names). A fixed [256]byte
		// stack buffer therefore panicked with "index out of range [256]"
		// on any name of 257+ bytes, so the buffer is sized to the input.
		lower := make([]byte, len(name))
		for i := 0; i < len(name); i++ {
			c := name[i]
			if c >= 'A' && c <= 'Z' {
				c |= 0x20
			}
			lower[i] = c
		}
		h := maphash.Bytes(keyNameHashSeed, lower)
		b.WriteString(strconv.FormatUint(h, 10))
	} else {
		// RFC 1035 §2.3.3: domain names are case-insensitive. Lower-case here
		// so that "Example.com" and "example.com" share a single cache entry
		// and an attacker cannot inflate the working-set with case-randomised
		// duplicates.
		for i := 0; i < len(name); i++ {
			c := name[i]
			if c >= 'A' && c <= 'Z' {
				c |= 0x20
			}
			b.WriteByte(c)
		}
	}

	// Use '|' as a field separator: DNS names cannot contain it on the wire
	// or in zone files, so it is unambiguous. This avoids the last-colon
	// confusion that broke ExtractQueryInfo when the DO-bit suffix was added.
	b.WriteByte('|')
	b.WriteString(strconv.FormatUint(uint64(qtype), 10))
	b.WriteByte('|')
	if doBit {
		b.WriteByte('1')
	} else {
		b.WriteByte('0')
	}
	return b.String()
}

// Get retrieves an entry from the cache.
// Returns nil if not found or expired.
// Uses RLock for the read-only fast path; promotion to MRU is probabilistic
// so the write lock is rarely taken on the hot path.
func (c *Cache) Get(key string) *Entry {
	s := c.shardOf(key)

	// Fast path: read-only lookup under shard RLock.
	s.mu.RLock()
	entry, exists := s.entries[key]
	if !exists {
		s.mu.RUnlock()
		atomic.AddUint64(&s.misses, 1)
		return nil
	}

	now := c.now()
	if entry.IsExpired(now) {
		s.mu.RUnlock()
		// Slow path: remove expired entry under exclusive lock.
		s.mu.Lock()
		// Re-verify the same entry is still there (may have changed).
		// The expiration counter tracks actual removals: an expired entry
		// retained for stale serving used to bump it on EVERY Get during
		// the grace window, inflating the metric per-lookup.
		if e, ok := s.entries[key]; ok && e == entry {
			if c.config().ServeStale && !entry.authoritative {
				if staleDeadlineReached(now, entry, c.config().StaleGrace) {
					s.removeEntry(entry)
					atomic.AddUint64(&s.expirations, 1)
				}
			} else {
				s.removeEntry(entry)
				atomic.AddUint64(&s.expirations, 1)
			}
		}
		atomic.AddUint64(&s.misses, 1)
		s.mu.Unlock()
		return nil
	}

	// Entry is valid. Probabilistic LRU promotion: skip the write lock on
	// most hits to avoid serializing the hot path. The first Get of a fresh
	// entry always promotes (CAS gate) so newly cached items reach MRU
	// before sampling applies.
	s.mu.RUnlock()
	hits := atomic.AddUint64(&s.hits, 1)

	// Fire async prefetch once per entry when we cross PrefetchDue.
	// SetPrefetchFunc has been wired since forever but nothing was
	// actually invoking it, so the prefetch feature was dead. The check
	// has to happen *before* the LRU-promotion early-return below,
	// otherwise probabilistic promotion (`hits & lruPromoteMask`) would
	// drop us back to the caller without ever firing prefetch on a hot
	// entry. We extract qtype from the cached message's question section
	// so the callback can re-resolve without re-parsing the key encoding.
	//
	// Snapshot c.prefetchFunc under c.callbackMu — SetPrefetchFunc
	// writes the field under that mutex, and the Delete/Invalidate
	// paths in this file already use this exact lock-snapshot pattern
	// for c.invalidateFunc. Reading the field unlocked was a data race
	// (per Go's memory model) even though no real-world caller swaps
	// the prefetch hook after startup. Use ShouldPrefetch first as a
	// cheap unlocked filter so we only pay the lock on entries that
	// actually crossed PrefetchDue.
	if entry.ShouldPrefetch(now) {
		c.callbackMu.Lock()
		fn := c.prefetchFunc
		entryFn := c.prefetchEntryFunc
		c.callbackMu.Unlock()
		if (fn != nil || entryFn != nil) && atomic.CompareAndSwapUint32(&entry.prefetchFired, 0, 1) {
			qtype := uint16(0)
			if entry.Message != nil && len(entry.Message.Questions) > 0 {
				qtype = entry.Message.Questions[0].QType
			}
			if entryFn != nil {
				go entryFn(key, qtype, entry)
			} else {
				go fn(key, qtype)
			}
		}
	}

	firstTouch := atomic.CompareAndSwapUint32(&entry.touched, 0, 1)
	if !firstTouch && hits&lruPromoteMask != 0 {
		return entry
	}

	s.mu.Lock()
	// Verify the SAME entry is still mapped to key. An identity check (not just
	// key presence) is required: between the unlocked read above and acquiring
	// this lock, a concurrent Set may have replaced this key with a new Entry.
	// Calling moveToFront on the stale, already-removed Entry would corrupt the
	// intrusive LRU list (double-remove → nil front/back). Mirrors the
	// identity-checked expiry path above.
	if e, ok := s.entries[key]; ok && e == entry {
		s.moveToFront(entry)
	}
	s.mu.Unlock()

	return entry
}

// GetStale retrieves a stale (expired but within grace period) cache entry.
// Per RFC 8767, stale entries should only be served when the upstream is
// unavailable. Returns nil if no stale entry exists or serve-stale is disabled.
// The returned entry has IsStale=true and TTL set to 30s (RFC 8767 §4).
func (c *Cache) GetStale(key string) *Entry {
	if !c.config().ServeStale {
		return nil
	}

	s := c.shardOf(key)
	s.mu.Lock()

	entry, exists := s.entries[key]
	if !exists || entry.authoritative {
		s.mu.Unlock()
		return nil
	}

	now := c.now()
	if !entry.IsExpired(now) {
		// Not expired — normal Get should be used
		s.mu.Unlock()
		return nil
	}

	// Check if within stale grace period
	if staleDeadlineReached(now, entry, c.config().StaleGrace) {
		// Past stale grace — remove it
		s.removeEntry(entry)
		s.mu.Unlock()
		return nil
	}

	// Serve the stale entry with a short TTL (RFC 8767 §4 recommends 30s)
	s.moveToFront(entry)
	atomic.AddUint64(&s.staleServed, 1)

	staleEntry := &Entry{
		Key:        entry.Key,
		QName:      entry.QName,
		RCode:      entry.RCode,
		TTL:        30, // RFC 8767: stale TTL
		ExpireTime: entry.ExpireTime,
		IsNegative: entry.IsNegative,
		IsStale:    true,
	}
	cachedMsg := entry.Message
	s.mu.Unlock()

	// Deep-copy outside the shard lock: stale serving fires for every query
	// during an upstream outage, and copying under the mutex would serialize
	// the whole shard behind allocation-heavy work. The cached Message is
	// never mutated in place, so copying from it unlocked is safe. Callers
	// own the returned copy and may hand it to reply() directly.
	staleEntry.Message = cachedMsg.Copy()
	// RFC 8767 §4: stale answers must carry a short TTL (30s), not the
	// TTLs the records were cached with.
	clampMessageTTLs(staleEntry.Message, 30)
	return staleEntry
}

// StaleServed returns the count of stale entries served.
func (c *Cache) StaleServed() uint64 {
	var total uint64
	for i := range c.shards {
		total += atomic.LoadUint64(&c.shards[i].staleServed)
	}
	return total
}

// ApplyTTLPolicy bounds the record TTLs in msg by the lifetime this cache
// would actually grant an entry stored with ttl, and returns that lifetime in
// seconds.
//
// Callers that both cache a response and send it to a client need this: Set
// deep-copies, so clamping inside the cache reaches the stored copy only. The
// response on the wire — the cache MISS, which is precisely the one that
// seeds every downstream cache — kept the raw upstream TTL. Under
// max_ttl=3600 an upstream TTL of 999999 was still handed to the client as
// 999999, so downstream held for 11 days what this server refreshes hourly.
//
// Only lowers TTLs: a min_ttl that extends the local entry must not inflate
// what the authority published.
func (c *Cache) ApplyTTLPolicy(msg *protocol.Message, ttl uint32) uint32 {
	duration := c.boundedTTL(ttl)
	secs := remainingSecondsUint32(duration)
	if msg != nil && secs > 0 {
		clampMessageTTLs(msg, secs)
	}
	return secs
}

// UnboundedTTL is a sentinel value meaning "no TTL was provided by the upstream
// resolver; apply the configured MaxTTL instead of treating it as zero." This
// avoids conflating "upstream provided no TTL" with "caller wants immediate
// expiry," which are distinct semantics both expressed as ttl=0 in Go's
// unsigned-integer calling convention.
//
// Use this sentinel when deriving a cache TTL from answer records that may not
// contain TTL information (e.g., synthesized or locally-generated answers).
// Callers that want an entry to expire immediately should pass ttl=0 directly,
// which boundedTTL passes through as zero, causing immediate expiry.
const UnboundedTTL uint32 = math.MaxUint32

// boundedTTL applies the configured min/max bounds to a raw TTL.
// A ttl value of 0 means the caller wants immediate expiry (zero remaining TTL).
// Use the UnboundedTTL sentinel if the intent is "no upstream TTL, apply MaxTTL."
func (c *Cache) boundedTTL(ttl uint32) time.Duration {
	if ttl == UnboundedTTL {
		// No TTL provided by the upstream resolver. Fall back to MaxTTL so
		// the entry is cached for the configured positive-caching window.
		duration := c.config().MaxTTL
		if duration < c.config().MinTTL {
			duration = c.config().MinTTL
		}
		return duration
	}
	// ttl=0 means "expire immediately": pass through as zero duration so the
	// entry is eligible for stale-serving immediately and ExpireTime = now.
	duration := time.Duration(ttl) * time.Second
	if duration < c.config().MinTTL {
		duration = c.config().MinTTL
	}
	if c.config().MaxTTL > 0 && duration > c.config().MaxTTL {
		duration = c.config().MaxTTL
	}
	return duration
}

// lockForInsert returns with insertMu held on success. UpdateConfig may have
// disabled and flushed the cache while the caller prepared its entry.
func (c *Cache) lockForInsert() bool {
	c.insertMu.Lock()
	if c.config().Disabled {
		c.insertMu.Unlock()
		return false
	}
	return true
}

// Set adds or updates an entry in the cache. The message is deep-copied
// before the shard lock is taken, so callers may keep using (and mutating)
// their copy after Set returns.
func (c *Cache) Set(key string, msg *protocol.Message, ttl uint32) {
	if c.config().Disabled {
		return
	}
	msg = msg.Copy() // copy outside the shard lock

	if !c.lockForInsert() {
		msg.Release()
		return
	}
	defer c.insertMu.Unlock()
	s := c.shardOf(key)
	s.mu.Lock()
	c.setInternal(s, key, msg, ttl, false)
	s.mu.Unlock()
	c.trimToCapacity(s)
}

// SetAuthoritative caches an answer built from this server's own zone data.
//
// Unlike Set, the message's record TTLs are stored exactly as the zone
// publishes them — max_ttl bounds how long this server holds forwarded data,
// not what an authority hands out — and the entry is never prefetched,
// persisted or served stale: the caller keys it by zone generation, so it
// stops being reachable as soon as the zone changes, and only zone data can
// rebuild it. ttl bounds the entry's lifetime; a zero ttl is not cached.
func (c *Cache) SetAuthoritative(key string, msg *protocol.Message, ttl uint32) {
	if ttl == 0 || msg == nil || c.config().Disabled {
		return
	}
	msg = msg.Copy()

	if !c.lockForInsert() {
		msg.Release()
		return
	}
	defer c.insertMu.Unlock()
	s := c.shardOf(key)
	s.mu.Lock()
	now := c.now()
	s.addEntry(key, &Entry{
		Key:           key,
		Message:       msg,
		RCode:         msg.Header.Flags.RCODE,
		TTL:           ttl,
		ExpireTime:    now.Add(time.Duration(ttl) * time.Second),
		insertedAt:    now,
		authoritative: true,
	})
	s.mu.Unlock()
	c.trimToCapacity(s)
}

// SetNegative adds a negative cache entry (NXDOMAIN or NODATA).
//
// The key alone cannot always be mapped back to a domain (MakeKey hashes
// names over maxKeyNameLen, and the resolver uses a "name:qtype" key that
// ExtractQueryInfo cannot parse), so entries stored through this method are
// invisible to InvalidatePattern. Callers that know the query name should
// use SetNegativeNamed instead.
func (c *Cache) SetNegative(key string, rcode uint8) {
	c.setNegative(key, "", rcode, c.config().NegativeTTL)
}

// SetNegativeNamed is SetNegative with the query name retained on the entry
// so that InvalidatePattern can match it regardless of key encoding.
func (c *Cache) SetNegativeNamed(key, name string, rcode uint8) {
	c.setNegative(key, name, rcode, c.config().NegativeTTL)
}

// SetNegativeWithTTL adds a negative cache entry with an RFC 2308 TTL in
// seconds (derived from the upstream SOA). The operator-configured negative
// TTL acts as a ceiling: the SOA value can shorten negative caching but never
// extend it, so a hostile or misconfigured zone cannot pin NXDOMAIN/NODATA
// answers beyond what the operator allowed.
func (c *Cache) SetNegativeWithTTL(key string, rcode uint8, ttl uint32) {
	c.setNegative(key, "", rcode, c.clampNegativeTTL(ttl))
}

// SetNegativeWithTTLNamed is SetNegativeWithTTL with the query name retained
// on the entry so that InvalidatePattern can match it regardless of key
// encoding.
func (c *Cache) SetNegativeWithTTLNamed(key, name string, rcode uint8, ttl uint32) {
	c.setNegative(key, name, rcode, c.clampNegativeTTL(ttl))
}

// clampNegativeTTL applies the operator-configured negative TTL as a ceiling
// on an RFC 2308 SOA-derived TTL in seconds.
func (c *Cache) clampNegativeTTL(ttl uint32) time.Duration {
	// ttl=0 means the caller has no SOA TTL (e.g. upstream didn't return one,
	// or the caller deliberately passed zero). Without this fallback the
	// entry would be stored with ExpireTime == now and immediately expired —
	// effectively disabling negative caching. SetNegativeMessage already
	// handles ttl <= 0 this way; keep the two paths consistent.
	if ttl == 0 {
		ttl = uint32(c.config().NegativeTTL / time.Second)
	}
	d := time.Duration(ttl) * time.Second
	if c.config().NegativeTTL > 0 && d > c.config().NegativeTTL {
		d = c.config().NegativeTTL
	}
	return d
}

func (c *Cache) setNegative(key, name string, rcode uint8, ttl time.Duration) {
	c.setNegativeEntry(key, name, rcode, nil, ttl)
}

// SetNegativeMessage adds a negative cache entry that keeps the full response
// message alongside the rcode. The message carries the SOA and the
// NSEC/NSEC3 (+RRSIG) denial-proof records from the Authority section —
// without them a cached negative served back to a DNSSEC validator (e.g. the
// resolver's own DS-lookup path during chain building) is an unprovable
// denial and turns Bogus. The ttl is in seconds (RFC 2308, from the SOA);
// the operator-configured negative TTL acts as a ceiling, as in
// SetNegativeWithTTL.
func (c *Cache) SetNegativeMessage(key string, rcode uint8, msg *protocol.Message, ttl uint32) {
	d := time.Duration(ttl) * time.Second
	if d <= 0 {
		d = c.config().NegativeTTL
	}
	if c.config().NegativeTTL > 0 && d > c.config().NegativeTTL {
		d = c.config().NegativeTTL
	}
	c.setNegativeEntry(key, "", rcode, msg.Copy(), d)
}

func (c *Cache) setNegativeEntry(key, name string, rcode uint8, msg *protocol.Message, ttl time.Duration) {
	if c.config().Disabled {
		return
	}
	// Apply min/max TTL constraints to negative TTL.
	// maxTTL == 0 means "no upper bound" — only clamp when a positive ceiling
	// has been configured (otherwise zero-clamp expires the entry immediately).
	if ttl < c.config().MinTTL {
		ttl = c.config().MinTTL
	}
	if c.config().MaxTTL > 0 && ttl > c.config().MaxTTL {
		ttl = c.config().MaxTTL
	}

	// Bound the stored message's own TTLs by the entry lifetime, exactly as
	// setInternal does for positive entries. Without this the entry expired
	// after the negative TTL while the SOA (and any NSEC/NSEC3 proof) inside it
	// kept the upstream TTL, so a cache hit served an NXDOMAIN whose SOA said
	// "cache me for 86400s" from an entry that expires in 60 — RFC 2308 §5 sets
	// the SOA TTL in a negative response to min(SOA.TTL, SOA.MINIMUM), which is
	// the value this cache already derives and stores as the lifetime. The
	// clamp only lowers TTLs, so an upstream that already publishes the
	// negative TTL is unaffected.
	if secs := remainingSecondsUint32(ttl); secs > 0 {
		clampMessageTTLs(msg, secs)
	}

	now := c.now()
	expireTime := now.Add(ttl)

	entry := &Entry{
		Key:        key,
		QName:      name,
		RCode:      rcode,
		Message:    msg,
		ExpireTime: expireTime,
		insertedAt: now,
		IsNegative: true,
	}

	s := c.shardOf(key)
	if !c.lockForInsert() {
		msg.Release()
		return
	}
	defer c.insertMu.Unlock()
	s.mu.Lock()
	s.addEntry(key, entry)
	s.mu.Unlock()
	c.trimToCapacity(s)
}

// setInternal adds or updates an entry with the given TTL. Must be called
// with the shard's mutex held. It takes ownership of msg — callers must pass
// a message that is not aliased elsewhere (deep-copy before locking if
// needed); copying here would run the allocation-heavy copy under the lock.
func (c *Cache) setInternal(s *cacheShard, key string, msg *protocol.Message, ttl uint32, isPrefetch bool) {
	// Apply min/max TTL constraints.
	duration := c.boundedTTL(ttl)

	// The entry lives for `duration`, so nothing in it may claim to be fresh
	// for longer. Without this, a configured max_ttl bounded only how long
	// THIS server treated the answer as fresh: the record TTLs inside the
	// cached message went out untouched, so an upstream TTL of 999999 was
	// still handed to clients as 999999 even under max_ttl=3600 — every
	// downstream cache then held for 11 days what this server refreshes
	// hourly. Clamping only lowers TTLs, so a min_ttl that extends the entry
	// never inflates what the authority actually published.
	// duration == 0 only when the caller asked for a zero TTL and no min_ttl
	// floor is configured; there is no ceiling to impose in that case, and
	// clamping to 0 would rewrite record TTLs the caller never bounded.
	if secs := remainingSecondsUint32(duration); secs > 0 {
		clampMessageTTLs(msg, secs)
	}

	now := c.now()
	expireTime := now.Add(duration)

	// Calculate prefetch time if enabled
	var prefetchDue time.Time
	canPrefetch := c.config().PrefetchEnabled && !isPrefetch
	if canPrefetch {
		prefetchOffset := c.config().PrefetchThreshold
		if duration > prefetchOffset {
			prefetchDue = expireTime.Add(-prefetchOffset)
		} else {
			canPrefetch = false
		}
	}

	entry := &Entry{
		Key:         key,
		Message:     msg,
		TTL:         ttl,
		ExpireTime:  expireTime,
		insertedAt:  now,
		CanPrefetch: canPrefetch,
		PrefetchDue: prefetchDue,
		IsNegative:  false,
	}

	s.addEntry(key, entry)
}

// addEntry adds an entry to the shard, handling eviction if needed.
// Must be called with s.mu held for writing.
func (s *cacheShard) addEntry(key string, entry *Entry) {
	// Check if key already exists. If it does we're replacing the
	// value at this key, so the net entry count is unchanged — drop
	// the old map entry too BEFORE the eviction loop, otherwise the
	// loop sees len == capacity and evicts an unrelated victim every
	// time a hot entry refreshes (a steady stream of upstream-served
	// refreshes for the same name would silently churn through the
	// rest of the shard).
	if oldEntry, exists := s.entries[key]; exists {
		s.intrusiveRemove(oldEntry)
		delete(s.entries, key)
	}

	// Evict oldest entries if at capacity
	for len(s.entries) >= s.capacity {
		if !s.evictOldest() {
			break
		}
	}

	// Add to map and LRU list
	s.pushFront(entry)
	s.entries[key] = entry
}

// removeEntry removes an entry from the shard.
// Must be called with s.mu held for writing.
func (s *cacheShard) removeEntry(entry *Entry) {
	s.intrusiveRemove(entry)
	delete(s.entries, entry.Key)
}

// evictOldest removes the least recently used entry. Returns true if an
// entry was evicted, false if the LRU list was empty.
// Must be called with s.mu held for writing.
func (s *cacheShard) evictOldest() bool {
	if s.lruBack == nil {
		return false
	}
	entry := s.lruBack
	s.removeEntry(entry)
	atomic.AddUint64(&s.evictions, 1)
	return true
}

// pushFront inserts entry at the front of the LRU list (most recently used).
func (s *cacheShard) pushFront(entry *Entry) {
	entry.prev = nil
	entry.next = s.lruFront
	if s.lruFront != nil {
		s.lruFront.prev = entry
	}
	s.lruFront = entry
	if s.lruBack == nil {
		s.lruBack = entry
	}
}

// moveToFront moves an existing entry to the front of the LRU list.
func (s *cacheShard) moveToFront(entry *Entry) {
	if entry == s.lruFront {
		return // already at front
	}
	s.intrusiveRemove(entry)
	s.pushFront(entry)
}

// intrusiveRemove unlinks an entry from the intrusive LRU list. It must not
// Release the entry's *Message: moveToFront unlinks live entries, and Get /
// GetStale hand the same *Message to callers that read it after the shard
// lock is dropped. Releasing here wiped every promoted hit and returned a
// still-referenced message to the pool (F67); the garbage collector reclaims
// it once the last holder lets go.
func (s *cacheShard) intrusiveRemove(entry *Entry) {
	if entry.prev != nil {
		entry.prev.next = entry.next
	} else {
		s.lruFront = entry.next
	}
	if entry.next != nil {
		entry.next.prev = entry.prev
	} else {
		s.lruBack = entry.prev
	}
	entry.prev = nil
	entry.next = nil
}

// EvictPercent removes approximately percent of entries from each shard,
// starting with the least recently used entries.
func (c *Cache) EvictPercent(percent int) {
	if percent <= 0 || percent > 100 {
		return
	}

	for i := range c.shards {
		s := &c.shards[i]
		s.mu.Lock()
		count := len(s.entries) * percent / 100
		if count == 0 && len(s.entries) > 0 {
			count = 1 // Always evict at least one if shard has entries
		}
		for j := 0; j < count; j++ {
			if !s.evictOldest() {
				break
			}
		}
		s.mu.Unlock()
	}
}

// SetInvalidateFunc sets the callback function for cache invalidation.
func (c *Cache) SetInvalidateFunc(fn func(key string)) {
	c.callbackMu.Lock()
	c.invalidateFunc = fn
	c.callbackMu.Unlock()
}

// Delete removes an entry from the cache.
func (c *Cache) Delete(key string) {
	s := c.shardOf(key)
	s.mu.Lock()
	notify := false
	if entry, exists := s.entries[key]; exists {
		s.removeEntry(entry)
		notify = true
	}
	s.mu.Unlock()

	if notify {
		c.callbackMu.Lock()
		fn := c.invalidateFunc
		c.callbackMu.Unlock()
		if fn != nil {
			fn(key)
		}
	}
}

// Clear removes all entries from the cache.
func (c *Cache) Clear() {
	for i := range c.shards {
		s := &c.shards[i]
		s.mu.Lock()
		// Unlink all entries. Messages are not Released: callers may still
		// hold them from an earlier Get (F67).
		for e := s.lruFront; e != nil; {
			next := e.next
			e.prev = nil
			e.next = nil
			e = next
		}
		s.entries = newShardEntries(s.capacity)
		s.lruFront = nil
		s.lruBack = nil
		s.mu.Unlock()
	}
}

// Flush is an alias for Clear.
func (c *Cache) Flush() {
	c.Clear()
}

// DeleteLocal removes an entry without triggering invalidation callback.
// Used when receiving invalidation from cluster to avoid broadcast loops.
func (c *Cache) DeleteLocal(key string) {
	s := c.shardOf(key)
	s.mu.Lock()
	if entry, exists := s.entries[key]; exists {
		s.removeEntry(entry)
	}
	s.mu.Unlock()
}

// Invalidate removes an entry and broadcasts invalidation to cluster.
func (c *Cache) Invalidate(key string) {
	c.Delete(key)
}

// InvalidatePattern removes entries matching a pattern and broadcasts invalidations.
// Pattern matches a domain and its subdomains (e.g. "example.com" matches
// "www.example.com" but not "badexample.com").
func (c *Cache) InvalidatePattern(pattern string) []string {
	pattern = normalizeInvalidatePattern(pattern)
	if pattern == "" {
		return nil
	}
	return c.invalidateMatching(func(domain string) bool {
		return invalidationPatternMatches(domain, pattern)
	})
}

// InvalidateName removes the entries of exactly one name (every record type,
// with and without the DO bit) and broadcasts the invalidations. Unlike
// InvalidatePattern it leaves the name's subdomains alone. Case and a trailing
// dot are ignored. It returns the removed keys.
func (c *Cache) InvalidateName(name string) []string {
	// The root's only dot distinguishes it from an unknown or empty name.
	if strings.TrimSpace(name) == "." {
		return c.invalidateMatching(func(domain string) bool { return domain == "." })
	}
	name = normalizeInvalidatePattern(name)
	if name == "" {
		return nil
	}
	return c.invalidateMatching(func(domain string) bool {
		return normalizeInvalidatePattern(domain) == name
	})
}

// invalidateMatching removes every entry whose query name satisfies match and
// notifies the invalidation callback of each removed key.
func (c *Cache) invalidateMatching(match func(domain string) bool) []string {
	var invalidated []string

	for i := range c.shards {
		s := &c.shards[i]
		s.mu.Lock()
		for key, entry := range s.entries {
			if match(entryDomain(key, entry)) {
				s.removeEntry(entry)
				invalidated = append(invalidated, key)
			}
		}
		s.mu.Unlock()
	}

	if len(invalidated) > 0 {
		c.callbackMu.Lock()
		fn := c.invalidateFunc
		c.callbackMu.Unlock()
		if fn != nil {
			for _, key := range invalidated {
				fn(key)
			}
		}
	}
	return invalidated
}

func normalizeInvalidatePattern(pattern string) string {
	// Match MakeKey's ASCII folding, including for non-UTF-8 labels.
	b := []byte(strings.TrimSuffix(strings.TrimSpace(pattern), "."))
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// entryDomain resolves the query name an entry was cached under.
//
// MakeKey replaces names longer than maxKeyNameLen with a keyed hash, so the
// key alone cannot be parsed back into a domain for those entries and
// ExtractQueryInfo returns the hash digits. Pattern invalidation therefore
// silently skipped every long-name entry.
//
// Three sources are tried in decreasing order of authority:
//
//  1. Entry.QName, set when the caller passed the name explicitly
//     (SetNegativeNamed and friends). This is the only source that works for
//     negative entries with no retained message.
//  2. The cached response's question section, which carries the real name
//     even when the key holds a hash.
//  3. The key itself, valid only for short names in MakeKey encoding.
//
// Entries stored through the unnamed SetNegative/SetNegativeWithTTL with a
// long or non-MakeKey key still resolve to "" and are skipped by pattern
// invalidation; they expire on their (short) negative TTL instead.
func entryDomain(key string, entry *Entry) string {
	if entry != nil && entry.QName != "" {
		return entry.QName
	}
	if entry != nil && entry.Message != nil {
		for _, q := range entry.Message.Questions {
			if q != nil && q.Name != nil {
				if name := q.Name.String(); name != "" {
					return name
				}
			}
		}
	}
	domain, _ := ExtractQueryInfo(key)
	return domain
}

func invalidationPatternMatches(domain, pattern string) bool {
	domain = normalizeInvalidatePattern(domain)
	return domain == pattern || strings.HasSuffix(domain, "."+pattern)
}

// Stats returns a copy of the current cache statistics, summed across shards.
func (c *Cache) Stats() Stats {
	var hits, misses, evictions, expirations, staleServed uint64
	var size int
	for i := range c.shards {
		s := &c.shards[i]
		hits += atomic.LoadUint64(&s.hits)
		misses += atomic.LoadUint64(&s.misses)
		evictions += atomic.LoadUint64(&s.evictions)
		expirations += atomic.LoadUint64(&s.expirations)
		staleServed += atomic.LoadUint64(&s.staleServed)
		s.mu.RLock()
		size += len(s.entries)
		s.mu.RUnlock()
	}

	return Stats{
		Hits:        hits,
		Misses:      misses,
		Evictions:   evictions,
		Expirations: expirations,
		StaleServed: staleServed,
		Size:        size,
		Capacity:    c.config().Capacity,
	}
}

// Size returns the current number of entries in the cache.
func (c *Cache) Size() int {
	var size int
	for i := range c.shards {
		c.shards[i].mu.RLock()
		size += len(c.shards[i].entries)
		c.shards[i].mu.RUnlock()
	}
	return size
}

// GetPrefetchable returns entries that are due for prefetching.
func (c *Cache) GetPrefetchable() []string {
	now := time.Now()
	var keys []string

	for i := range c.shards {
		s := &c.shards[i]
		s.mu.RLock()
		for _, entry := range s.entries {
			if entry.ShouldPrefetch(now) {
				keys = append(keys, entry.Key)
			}
		}
		s.mu.RUnlock()
	}

	return keys
}

// SetPrefetchFunc sets the callback function for prefetching.
func (c *Cache) SetPrefetchFunc(fn func(key string, qtype uint16)) {
	c.callbackMu.Lock()
	c.prefetchFunc = fn
	c.callbackMu.Unlock()
}

// SetPrefetchEntryFunc sets a prefetch callback that also receives the exact
// entry whose hit scheduled the refresh. The identity lets completion reject
// stale work after invalidation or replacement.
func (c *Cache) SetPrefetchEntryFunc(fn func(key string, qtype uint16, entry *Entry)) {
	c.callbackMu.Lock()
	c.prefetchEntryFunc = fn
	c.callbackMu.Unlock()
}

// GetConfig returns a snapshot of the cache's current runtime
// configuration. Used by callers that want to honor "patch
// semantics" — read current, modify, UpdateConfig — without
// reset-to-zero pitfalls on omitted fields. The snapshot is always
// internally consistent (never a mix of two configs).
func (c *Cache) GetConfig() Config {
	return *c.config()
}

// UpdateConfig updates the runtime cache configuration.
// This allows changing cache behavior without restarting the server.
func (c *Cache) UpdateConfig(cfg Config) {
	c.insertMu.Lock()
	defer c.insertMu.Unlock()
	c.cfgMu.Lock()
	next := cfg
	c.cfg.Store(&next)
	c.cfgMu.Unlock()

	if cfg.Disabled {
		c.Flush()
		return
	}
	perShard := perShardCapacity(cfg.Capacity)
	for i := range c.shards {
		s := &c.shards[i]
		s.mu.Lock()
		s.capacity = perShard
		// A capacity reduction is a memory bound, not merely a limit for
		// future inserts. Trim each shard immediately so a hot-reload cannot
		// leave the cache indefinitely above its newly configured ceiling.
		for len(s.entries) > s.capacity {
			if !s.evictOldest() {
				break
			}
		}
		s.mu.Unlock()
	}
	c.trimToCapacity(nil)
}

// config returns the current immutable configuration snapshot.
// Disabled reports whether the cache stores nothing (cache.enabled: false).
func (c *Cache) Disabled() bool { return c.config().Disabled }

func (c *Cache) config() *Config {
	return c.cfg.Load()
}

// OnPrefetchComplete replaces an entry after a successful refresh. The fresh
// entry is eligible for prefetch again in its new TTL cycle: PrefetchDue and
// prefetchFired belong to that cycle, so reusing the old one-shot state would
// make a hot entry refresh only once and then expire on the next cycle.
func (c *Cache) OnPrefetchComplete(key string, msg *protocol.Message, ttl uint32) {
	c.onPrefetchComplete(key, nil, msg, ttl)
}

// OnPrefetchCompleteIfCurrent replaces key only while expected is still the
// entry mapped to it. A background refresh must not resurrect an invalidated
// entry or overwrite a newer value that arrived while its query was in flight.
func (c *Cache) OnPrefetchCompleteIfCurrent(key string, expected *Entry, msg *protocol.Message, ttl uint32) bool {
	return c.onPrefetchComplete(key, expected, msg, ttl)
}

func (c *Cache) onPrefetchComplete(key string, expected *Entry, msg *protocol.Message, ttl uint32) bool {
	if c.config().Disabled {
		return false
	}
	msg = msg.Copy() // setInternal takes ownership; copy outside the shard lock

	if !c.lockForInsert() {
		msg.Release()
		return false
	}
	defer c.insertMu.Unlock()
	s := c.shardOf(key)
	s.mu.Lock()
	if expected != nil && s.entries[key] != expected {
		s.mu.Unlock()
		msg.Release()
		return false
	}

	// The new PrefetchDue is in the future, and its fresh prefetchFired gate
	// prevents duplicate callbacks once that threshold is reached.
	c.setInternal(s, key, msg, ttl, false)
	s.mu.Unlock()
	c.trimToCapacity(s)
	return true
}

// trimToCapacity enforces Config.Capacity across all shards. insertMu must be
// held, so concurrent inserts cannot race the check. Removals may run in
// parallel but can only reduce the total. preferred is the shard that received
// the newest insert; evicting its LRU first avoids disturbing unrelated shards
// when the global bound alone caused the overflow.
func (c *Cache) trimToCapacity(preferred *cacheShard) {
	limit := c.config().Capacity
	if limit <= 0 {
		return // preserve the legacy zero-config behavior used by lightweight callers
	}
	for c.Size() > limit {
		evicted := false
		if preferred != nil {
			preferred.mu.Lock()
			evicted = preferred.evictOldest()
			preferred.mu.Unlock()
		}
		if !evicted {
			for i := range c.shards {
				s := &c.shards[i]
				s.mu.Lock()
				evicted = s.evictOldest()
				s.mu.Unlock()
				if evicted {
					break
				}
			}
		}
		if !evicted {
			return
		}
	}
}

// ExtractQueryInfo extracts the query name and type from a cache key.
// Returns empty values if the key format is unexpected.
func ExtractQueryInfo(key string) (string, uint16) {
	// Cache keys produced by MakeKey use the form "name|qtype|dobit" with '|'
	// separators. Split on the first two '|' characters: the first delimits
	// the name from the qtype, the second separates qtype from the DO bit
	// (which is discarded here — callers wanting it should parse the key
	// directly). Legacy ':' keys are no longer supported.
	first := strings.IndexByte(key, '|')
	if first < 0 {
		return "", 0
	}
	rest := key[first+1:]
	second := strings.IndexByte(rest, '|')
	var typeStr string
	if second < 0 {
		typeStr = rest
	} else {
		typeStr = rest[:second]
	}
	qtype, err := strconv.ParseUint(typeStr, 10, 16)
	if err != nil {
		return "", 0
	}
	return key[:first], uint16(qtype)
}

// CacheEntryJSON is a JSON-serializable cache entry for persistence.
type CacheEntryJSON struct {
	Key        string    `json:"key"`
	WireBytes  []byte    `json:"wire"`
	TTL        uint32    `json:"ttl"`
	RCode      uint8     `json:"rcode"`
	IsNegative bool      `json:"negative"`
	ExpireTime time.Time `json:"expire_time"`
}

// Save returns a serializable snapshot of all non-negative cache entries.
// Negative entries are excluded because they have very short TTLs and
// add little value on restart. Only entries that have not yet expired are included.
func (c *Cache) Save() []CacheEntryJSON {
	now := time.Now()
	var entries []CacheEntryJSON

	for i := range c.shards {
		s := &c.shards[i]
		s.mu.RLock()
		for _, entry := range s.entries {
			// Skip expired entries
			if entry.IsExpired(now) {
				continue
			}
			// Skip negative entries (short TTL, low value on restart)
			if entry.IsNegative {
				continue
			}
			// Skip authoritative answers: their keys name this process's
			// zone generations and can never be hit after a restart.
			if entry.authoritative {
				continue
			}
			// Skip entries without a message (shouldn't happen)
			if entry.Message == nil {
				continue
			}

			// Pack message to wire format
			buf := make([]byte, entry.Message.WireLength())
			n, err := entry.Message.Pack(buf)
			if err != nil {
				continue // Skip entries that can't be packed
			}

			entries = append(entries, CacheEntryJSON{
				Key:        entry.Key,
				WireBytes:  buf[:n],
				TTL:        entry.TTL,
				RCode:      entry.RCode,
				IsNegative: entry.IsNegative,
				ExpireTime: entry.ExpireTime,
			})
		}
		s.mu.RUnlock()
	}

	return entries
}

// Load restores cache entries from a previously saved snapshot.
// Only non-expired entries are restored. Entries that have already
// expired are skipped. The cache is not cleared before loading.
func (c *Cache) Load(entries []CacheEntryJSON) (restored int) {
	if c.config().Disabled {
		return 0
	}
	now := time.Now()
	for _, e := range entries {
		// Skip expired entries
		if e.ExpireTime.Before(now) {
			continue
		}

		// Unpack the wire-format message
		msg, err := protocol.UnpackMessage(e.WireBytes)
		if err != nil {
			continue
		}

		// Calculate remaining TTL
		remainingTTL := remainingSecondsUint32(e.ExpireTime.Sub(now))
		if remainingTTL == 0 {
			msg.Release()
			continue
		}

		// Use setInternal to add without triggering callbacks
		s := c.shardOf(e.Key)
		if !c.lockForInsert() {
			msg.Release()
			return restored
		}
		s.mu.Lock()
		c.setInternal(s, e.Key, msg, remainingTTL, false)
		// Restoring must not restart the MinTTL window or extend the saved
		// expiry. The snapshot's remaining lifetime is already policy-bounded.
		entry := s.entries[e.Key]
		if entry.ExpireTime.After(e.ExpireTime) {
			entry.ExpireTime = e.ExpireTime
			clampMessageTTLs(entry.Message, remainingTTL)
			if entry.CanPrefetch {
				threshold := c.config().PrefetchThreshold
				entry.CanPrefetch = e.ExpireTime.Sub(c.now()) > threshold
				entry.PrefetchDue = entry.ExpireTime.Add(-threshold)
			}
		}
		s.mu.Unlock()
		c.trimToCapacity(s)
		c.insertMu.Unlock()
		restored++
	}

	return restored
}
