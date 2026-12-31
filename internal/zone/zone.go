package zone

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"github.com/nothingdns/nothingdns/internal/protocol"
)

// maxIncludeDepth is the maximum nesting depth for $INCLUDE directives
// to prevent infinite recursion from circular includes.
const maxIncludeDepth = 10

// maxGenerateRecords is the maximum number of records $GENERATE can produce
// to prevent memory exhaustion from maliciously large ranges.
const maxGenerateRecords = 65536

// RecordChange represents a single record addition or deletion
// Used for IXFR (Incremental Zone Transfer) journaling
type RecordChange struct {
	Name  string
	Type  uint16 // protocol.TypeA, protocol.TypeAAAA, etc.
	TTL   uint32
	RData string
}

// ZoneChange represents a set of changes made to a zone in one update
type ZoneChange struct {
	OldSerial uint32
	NewSerial uint32
	Added     []RecordChange
	Deleted   []RecordChange
}
type Zone struct {
	// Origin is the root domain name of the zone (e.g., "example.com.")
	Origin string

	// DefaultTTL is the default TTL for records without explicit TTL.
	DefaultTTL uint32

	// SOA is the Start of Authority record.
	SOA *SOARecord

	// Records stores all resource records by domain name.
	// Key is the fully qualified domain name.
	Records map[string][]Record

	// NS records for the zone apex.
	NS []NSRecord

	// ZONEMD is the zone message digest for integrity verification (RFC 8976).
	// Computed on zone load if ZONEMD is enabled in config.
	ZONEMD *ZONEMD

	// Warnings lists what the zone-file parser skipped, one line each
	// (currently out-of-zone records). Loaders log them; they are not zone
	// content.
	Warnings []string

	// entNames is the set of empty non-terminals: names that exist in this
	// zone as DNS nodes because they have descendants, but own no records of
	// their own (RFC 4592 §2.2.2). Derived from Records; see ensureENTIndex.
	//
	// It is rebuilt from the live zone on every lookup rather than cached
	// against a staleness counter: Records is an exported field that
	// transfer/DDNS code mutates directly, so no counter kept here can
	// observe every change to the owner set.
	entNames map[string]struct{}

	// mu protects Records, SOA, NS, ZONEMD, and the ENT index from
	// concurrent access.
	mu sync.RWMutex

	// cacheID and generation identify the zone's current content for answer
	// caching (see CacheTag). cacheID is assigned on first use; generation
	// advances on every exported Unlock, which every in-place mutation path
	// (record API, DDNS, serial bumps) goes through. Zones replaced
	// wholesale (reload, AXFR/IXFR) are new objects with a new cacheID,
	// unless a reload finds the content unchanged (InheritCacheTag).
	cacheID    atomic.Uint64
	generation atomic.Uint64
}

// zoneCacheIDs hands out process-unique zone cache identities.
var zoneCacheIDs atomic.Uint64

// Record represents a single DNS resource record in a zone.
type Record struct {
	Name  string // Domain name (relative or absolute)
	TTL   uint32 // Time to live in seconds
	Class string // Usually "IN" for Internet
	Type  string // Record type (A, AAAA, CNAME, etc.)
	RData string // Record data (type-specific)
	Line  int    // Line number in source file (for error reporting)
}

// SOARecord represents a Start of Authority record.
type SOARecord struct {
	Name    string // Zone name
	TTL     uint32
	MName   string // Primary name server
	RName   string // Responsible person's email
	Serial  uint32 // Zone serial number
	Refresh uint32 // Refresh interval
	Retry   uint32 // Retry interval
	Expire  uint32 // Expire interval
	Minimum uint32 // Minimum TTL (negative caching)
}

// NSRecord represents an NS record.
type NSRecord struct {
	Name    string // Domain name
	TTL     uint32
	NSDName string // Name server hostname
}

// ARecord represents an A record.
type ARecord struct {
	Name    string
	TTL     uint32
	Address net.IP
}

// AAAARecord represents an AAAA record.
type AAAARecord struct {
	Name    string
	TTL     uint32
	Address net.IP
}

// CNAMERecord represents a CNAME record.
type CNAMERecord struct {
	Name  string
	TTL   uint32
	CName string // Canonical name
}

// MXRecord represents an MX record.
type MXRecord struct {
	Name       string
	TTL        uint32
	Preference uint16
	Exchange   string // Mail server hostname
}

// TXTRecord represents a TXT record.
type TXTRecord struct {
	Name string
	TTL  uint32
	Text string // TXT data (can contain multiple strings)
}

// PTRRecord represents a PTR record.
type PTRRecord struct {
	Name     string
	TTL      uint32
	PtrDName string // Domain name
}

// SRVRecord represents an SRV record.
type SRVRecord struct {
	Name     string
	TTL      uint32
	Priority uint16
	Weight   uint16
	Port     uint16
	Target   string
}

// NewZone creates a new empty zone.
func NewZone(origin string) *Zone {
	return &Zone{
		Origin:  strings.ToLower(canonicalize(origin)),
		Records: make(map[string][]Record),
	}
}

// Lock acquires the the zone's write lock.
func (z *Zone) Lock() {
	z.mu.Lock()
}

// Unlock releases the zone's write lock. Callers take the write lock to
// mutate the zone, so releasing it advances the zone's cache generation —
// before the release, so a reader that observes the new data also observes
// the new generation.
func (z *Zone) Unlock() {
	z.generation.Add(1)
	z.mu.Unlock()
}

// CacheTag identifies the zone's current content: answers built from the zone
// may be cached under it, and any change to the zone (or its replacement by a
// new Zone) yields a different tag. Read it before looking records up, so an
// answer is never filed under a newer tag than the data it was built from.
func (z *Zone) CacheTag() (id, generation uint64) {
	id = z.cacheID.Load()
	if id == 0 {
		z.cacheID.CompareAndSwap(0, zoneCacheIDs.Add(1))
		id = z.cacheID.Load()
	}
	return id, z.generation.Load()
}

// InheritCacheTag hands old's cache identity to z when both hold the same
// content, so answers cached from old stay valid for z: a reload of an
// unchanged zone file does not empty the answer cache. old is given a fresh
// identity, so nothing still reading the retired object can file answers
// under the tag z now owns. Call it before z is published. It reports
// whether the tag was inherited.
func (z *Zone) InheritCacheTag(old *Zone) bool {
	if old == nil || old == z || old.cacheID.Load() == 0 || !z.sameContent(old) {
		return false
	}
	id, gen := old.CacheTag()
	old.cacheID.Store(zoneCacheIDs.Add(1))
	z.cacheID.Store(id)
	z.generation.Store(gen)
	return true
}

// sameContent reports whether z and o serve identical data. Record source
// line numbers are ignored; record order is not, since it is answer order.
func (z *Zone) sameContent(o *Zone) bool {
	z.mu.RLock()
	defer z.mu.RUnlock()
	o.mu.RLock()
	defer o.mu.RUnlock()

	if z.Origin != o.Origin || z.DefaultTTL != o.DefaultTTL ||
		!reflect.DeepEqual(z.SOA, o.SOA) || !reflect.DeepEqual(z.NS, o.NS) ||
		!reflect.DeepEqual(z.ZONEMD, o.ZONEMD) || len(z.Records) != len(o.Records) {
		return false
	}
	for name, recs := range z.Records {
		other, ok := o.Records[name]
		if !ok || len(recs) != len(other) {
			return false
		}
		for i := range recs {
			a, b := recs[i], other[i]
			a.Line, b.Line = 0, 0
			if a != b {
				return false
			}
		}
	}
	return true
}

// RLock acquires the the zone's read lock.
func (z *Zone) RLock() {
	z.mu.RLock()
}

// RUnlock releases the zone's read lock.
func (z *Zone) RUnlock() {
	z.mu.RUnlock()
}

// canonicalize ensures a domain name ends with a dot.
func canonicalize(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return "."
	}
	if !strings.HasSuffix(name, ".") {
		return name + "."
	}
	return name
}

func nameInZone(name, origin string) bool {
	name = strings.ToLower(canonicalize(name))
	origin = strings.ToLower(canonicalize(origin))
	if origin == "." {
		return true
	}
	return name == origin || strings.HasSuffix(name, "."+origin)
}

// makeAbsolute converts a potentially relative name to absolute using the origin.
func makeAbsolute(name, origin string) string {
	name = strings.TrimSpace(name)
	origin = canonicalize(origin)
	if name == "" || name == "@" {
		return origin
	}
	if strings.HasSuffix(name, ".") {
		return name
	}
	if origin == "." {
		return name + "."
	}
	return name + "." + origin
}

// ParseFile parses a zone file and returns a Zone.
func ParseFile(filename string, r io.Reader) (*Zone, error) {
	p := &parser{
		filename: filename,
		scanner:  bufio.NewScanner(r),
		lineNum:  0,
		zone: &Zone{
			Origin:  ".",
			Records: make(map[string][]Record),
		},
	}
	return p.parse()
}

// ParseStored parses zone text this server stored or replicated itself (a
// Raft snapshot, a gossip zone push, a persisted slave zone) rather than a
// file an operator wrote. Records that ParseFile refuses because they cannot
// be served (bad RDATA such as `A host.example.`, a bad owner name, a second
// SOA) are skipped and noted in Warnings instead of failing the whole zone:
// earlier releases accepted and stored them, and refusing them here kept a
// node from restoring its own state at start.
func ParseStored(filename string, r io.Reader) (*Zone, error) {
	p := &parser{
		filename: filename,
		scanner:  bufio.NewScanner(r),
		zone: &Zone{
			Origin:  ".",
			Records: make(map[string][]Record),
		},
		lenient: true,
	}
	return p.parse()
}

// parser handles the parsing of zone files.
type parser struct {
	filename       string
	scanner        *bufio.Scanner
	lineNum        int
	zone           *Zone
	lastOwner      string // Last seen owner name (for continuation lines)
	parenDepth     int    // Parenthesis nesting depth for multi-line records
	lineBuf        string // Accumulated line content across parenthesized spans
	lineStart      int    // Line number where the current multi-line record started
	recordIndented bool   // Whether the current multi-line record's opening line was indented (owner inherited)
	includeDepth   int    // Current $INCLUDE nesting depth (0 = top-level file)
	apex           string // The zone's own origin: the first $ORIGIN of the top-level file
	sawTTL         bool   // A $TTL directive was seen
	lastTTL        uint32 // TTL of the last record that stated one (no-$TTL files)
	haveLastTTL    bool
	pendingTTL     []pendingTTL // records that got no TTL from anywhere yet
	lenient        bool         // skip unservable records with a warning (ParseStored)
}

// skipRecord notes a record ParseStored drops instead of failing the zone.
func (p *parser) skipRecord(record Record, reason string) {
	p.zone.Warnings = append(p.zone.Warnings, fmt.Sprintf("%s:%d: skipping %s %s record: %s",
		p.filename, record.Line, record.Name, record.Type, reason))
}

// pendingTTL names a record stored with no TTL available (no $TTL, no earlier
// explicit TTL): it takes the SOA minimum once the file has been read.
type pendingTTL struct {
	name    string
	idx     int
	nsIndex int // position before handleSpecialRecord appends an NS
}

// parse performs the actual parsing.
func (p *parser) parse() (*Zone, error) {
	for p.scanner.Scan() {
		p.lineNum++
		rawLine := p.scanner.Text()
		line := strings.TrimSpace(rawLine)

		// If we're inside a parenthesized multi-line record, accumulate lines
		if p.parenDepth > 0 {
			// Strip comments from continuation line — quote-aware: a ';' inside
			// a quoted string (e.g. a DKIM TXT record) must not truncate it.
			line = strings.TrimSpace(stripZoneComment(line))
			if line == "" {
				continue
			}
			p.lineBuf += " " + line
			// Count parens quote-aware: parens inside quoted strings are
			// content, not continuation markers.
			inQuote := false
			escape := false
			for _, ch := range line {
				if escape {
					escape = false
					continue
				}
				if ch == '\\' {
					escape = true
					continue
				}
				if ch == '"' {
					inQuote = !inQuote
					continue
				}
				if !inQuote {
					if ch == '(' {
						p.parenDepth++
					} else if ch == ')' {
						p.parenDepth--
					}
				}
			}
			if p.parenDepth <= 0 {
				// Multi-line record complete — parse the joined line. Owner
				// inheritance is decided by the record's *opening* line
				// (captured in p.recordIndented), not by this closing-paren
				// line which is usually indented.
				p.parenDepth = 0
				combined := p.lineBuf
				p.lineBuf = ""
				// Strip the continuation parens quote-aware: only unquoted
				// parens are line-continuation markers; quoted parens are
				// record content.
				stripped := make([]byte, 0, len(combined))
				inQuote = false
				escape = false
				for i := 0; i < len(combined); i++ {
					ch := combined[i]
					if escape {
						stripped = append(stripped, ch)
						escape = false
						continue
					}
					if ch == '\\' {
						stripped = append(stripped, ch)
						escape = true
						continue
					}
					if ch == '"' {
						inQuote = !inQuote
						stripped = append(stripped, ch)
						continue
					}
					if !inQuote && (ch == '(' || ch == ')') {
						stripped = append(stripped, ' ')
						continue
					}
					stripped = append(stripped, ch)
				}
				combined = string(stripped)
				if err := p.parseRecordOwned(combined, p.recordIndented); err != nil {
					return nil, fmt.Errorf("%s:%d: %w", p.filename, p.lineStart, err)
				}
			}
			continue
		}

		// Skip empty lines and comments
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}

		// Handle control entries ($ORIGIN, $TTL, $INCLUDE)
		// Stored text has only the two directives WriteZone emits; any other
		// line with a "$" is a record that an earlier release accepted.
		if strings.HasPrefix(line, "$") && (!p.lenient || strings.HasPrefix(line, "$ORIGIN ") || strings.HasPrefix(line, "$TTL ")) {
			if err := p.handleControl(stripZoneComment(line)); err != nil {
				return nil, fmt.Errorf("%s:%d: %w", p.filename, p.lineNum, err)
			}
			continue
		}

		// Only unquoted parentheses outside comments open a continuation.
		depth := 0
		inQuote, escaped := false, false
		for _, ch := range stripZoneComment(line) {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '"' {
				inQuote = !inQuote
				continue
			}
			if !inQuote {
				switch ch {
				case '(':
					depth++
				case ')':
					depth--
				}
			}
		}
		if depth > 0 {
			// Start accumulating a multi-line record. Capture whether the
			// opening line was indented (owner inherited) now, before the
			// scanner advances to the continuation/closing lines.
			p.parenDepth = depth
			p.lineStart = p.lineNum
			p.recordIndented = len(rawLine) > 0 && (rawLine[0] == ' ' || rawLine[0] == '\t')
			// Strip comments from first line — quote-aware, same as the
			// continuation lines and parseRecordOwned.
			line = strings.TrimSpace(stripZoneComment(line))
			p.lineBuf = line
			continue
		}

		// Parse resource record. Owner inheritance is decided by this line's
		// own leading whitespace (rawLine still holds it here).
		ownerInherited := len(rawLine) > 0 && (rawLine[0] == ' ' || rawLine[0] == '\t')
		if err := p.parseRecordOwned(line, ownerInherited); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", p.filename, p.lineNum, err)
		}
	}

	if err := p.scanner.Err(); err != nil {
		return nil, fmt.Errorf("%s: read error: %w", p.filename, err)
	}

	// Handle unclosed parenthesis
	if p.parenDepth > 0 {
		return nil, fmt.Errorf("%s:%d: unclosed parenthesis", p.filename, p.lineStart)
	}

	if p.apex != "" && p.includeDepth == 0 {
		p.zone.Origin = p.apex
	}
	if p.includeDepth == 0 && len(p.pendingTTL) > 0 && p.zone.SOA != nil {
		min := p.zone.SOA.Minimum
		for _, pt := range p.pendingTTL {
			if recs := p.zone.Records[pt.name]; pt.idx < len(recs) {
				recs[pt.idx].TTL = min
				if recs[pt.idx].Type == "NS" {
					p.zone.NS[pt.nsIndex].TTL = min
				}
				if recs[pt.idx].Type == "SOA" {
					p.zone.SOA.TTL = min
				}
			}
		}
		if !p.sawTTL && p.zone.DefaultTTL == 0 {
			p.zone.DefaultTTL = min
		}
	}
	if p.includeDepth == 0 {
		p.dropOutOfZone()
	}
	return p.zone, nil
}

// dropOutOfZone removes records whose owner is not the zone apex or a name
// below it, and notes each one in Warnings. Such data ("foo.example.org. A"
// in the example.com. file) is not the zone's: it was served as
// authoritative, shipped by AXFR/IXFR and signed into the denial chain. Like
// BIND, the parser ignores it with a warning instead of refusing the file
// (RFC 5936 §3.5; a transfer with it is already rejected, F696).
func (p *parser) dropOutOfZone() {
	origin := p.zone.Origin
	if origin == "" || origin == "." {
		return
	}
	var names []string
	for name := range p.zone.Records {
		if !nameInZone(name, origin) {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return
	}
	sort.Strings(names)
	for _, name := range names {
		for _, rec := range p.zone.Records[name] {
			p.zone.Warnings = append(p.zone.Warnings, fmt.Sprintf("%s:%d: ignoring out-of-zone record %s %s (zone %s)",
				p.filename, rec.Line, name, rec.Type, origin))
		}
		delete(p.zone.Records, name)
	}
	p.zone.NS = slices.DeleteFunc(p.zone.NS, func(ns NSRecord) bool { return !nameInZone(ns.Name, origin) })
}

// handleControl handles control entries like $ORIGIN, $TTL, $INCLUDE.
func (p *parser) handleControl(line string) error {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return nil
	}

	directive := strings.ToUpper(fields[0])

	switch directive {
	case "$ORIGIN":
		if len(fields) < 2 {
			return fmt.Errorf("$ORIGIN requires a domain name")
		}
		// Lower-case: owner names are keyed in lower case, and the manager
		// and API look zones up by lower-cased name; a mixed-case origin made
		// the zone unfindable and Records[z.Origin] miss its own apex.
		//
		// zone.Origin is also the origin names are resolved against while
		// parsing, so a later $ORIGIN (a sub-delegation section) changes it
		// for the lines that follow; the zone's own origin is the first one
		// and is put back when the file ends. A relative $ORIGIN is relative
		// to the current one (RFC 1035 §5.1).
		p.zone.Origin = strings.ToLower(makeAbsolute(fields[1], p.zone.Origin))
		if p.apex == "" && p.includeDepth == 0 {
			p.apex = p.zone.Origin
		}

	case "$TTL":
		if len(fields) < 2 {
			return fmt.Errorf("$TTL requires a value")
		}
		ttl, err := parseTTL(fields[1])
		if err != nil {
			return fmt.Errorf("invalid $TTL: %w", err)
		}
		p.zone.DefaultTTL = ttl
		p.sawTTL = true

	case "$GENERATE":
		return p.handleGenerate(line, fields[1:])

	case "$INCLUDE":
		args := fields[1:]
		rest := strings.TrimSpace(line[len(fields[0]):])
		if strings.HasPrefix(rest, `"`) {
			quoted, err := strconv.QuotedPrefix(rest)
			if err != nil {
				return fmt.Errorf("invalid $INCLUDE filename: %w", err)
			}
			args = append([]string{quoted[1 : len(quoted)-1]}, strings.Fields(rest[len(quoted):])...)
		}
		return p.handleInclude(args)

	default:
		return fmt.Errorf("unknown control directive: %s", directive)
	}

	return nil
}

// handleInclude processes the $INCLUDE directive per RFC 1035.
// Syntax: $INCLUDE filename [origin]
//
// The named file is read and parsed at the current point in the zone.
// If an optional origin is given, it temporarily overrides $ORIGIN for
// the scope of the included file only. After parsing completes, the
// original origin is restored.
//
// Nested includes are allowed up to maxIncludeDepth to prevent infinite
// recursion from circular references.
func (p *parser) handleInclude(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("$INCLUDE requires a filename")
	}

	if p.includeDepth >= maxIncludeDepth {
		return fmt.Errorf("$INCLUDE depth limit exceeded (max %d)", maxIncludeDepth)
	}

	includeFile := args[0]

	// SECURITY: Absolute paths are rejected unconditionally. The previous
	// implementation skipped the zone-directory confinement check when
	// filepath.IsAbs(args[0]) was true, so `$INCLUDE /etc/shadow` reached
	// os.Open. Zone authors must use paths relative to the parent zone file.
	if filepath.IsAbs(includeFile) {
		return fmt.Errorf("$INCLUDE absolute path not allowed: %s", includeFile)
	}

	// SECURITY: Validate the include path is local (no traversal).
	// filepath.IsLocal replaces the weaker strings.Contains("..") blacklist (LOW-007).
	if !filepath.IsLocal(includeFile) {
		return fmt.Errorf("$INCLUDE path traversal attempt blocked: %s", includeFile)
	}

	// Resolve relative to the directory of the current file
	if p.filename != "" {
		includeFile = filepath.Join(filepath.Dir(p.filename), includeFile)
	}

	// Validate the resolved path stays within the zone directory.
	cleanPath := filepath.Clean(includeFile)
	if p.filename != "" {
		zoneDir := filepath.Dir(p.filename)
		rel, err := filepath.Rel(zoneDir, cleanPath)
		if err != nil || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || rel == ".." {
			return fmt.Errorf("$INCLUDE path traversal attempt blocked: %s", includeFile)
		}
	}

	// Save current origin so we can restore it after the include
	savedOrigin := p.zone.Origin

	// Check for symlinks to prevent path disclosure
	info, err := os.Lstat(includeFile)
	if err != nil {
		p.zone.Origin = savedOrigin
		return fmt.Errorf("$INCLUDE %s: %w", includeFile, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		p.zone.Origin = savedOrigin
		return fmt.Errorf("$INCLUDE %s: symlinks are not allowed", includeFile)
	}

	// If an origin override was specified, apply it for the included file
	if len(args) >= 2 {
		// Like $ORIGIN, a relative name is relative to the current origin.
		p.zone.Origin = strings.ToLower(makeAbsolute(args[1], p.zone.Origin))
	}

	f, err := os.Open(includeFile)
	if err != nil {
		// Restore origin before returning error
		p.zone.Origin = savedOrigin
		return fmt.Errorf("$INCLUDE %s: %w", includeFile, err)
	}
	defer f.Close()

	// Create a child parser that shares the same zone and inherits state
	child := &parser{
		filename:     includeFile,
		scanner:      bufio.NewScanner(f),
		zone:         p.zone,
		lastOwner:    p.lastOwner,
		includeDepth: p.includeDepth + 1,
		apex:         p.apex,
		lenient:      p.lenient,
		sawTTL:       p.sawTTL,
		lastTTL:      p.lastTTL,
		haveLastTTL:  p.haveLastTTL,
	}

	if _, err := child.parse(); err != nil {
		p.zone.Origin = savedOrigin
		return err
	}
	p.pendingTTL = append(p.pendingTTL, child.pendingTTL...)
	p.lastTTL, p.haveLastTTL = child.lastTTL, child.haveLastTTL
	p.sawTTL = child.sawTTL
	p.apex = child.apex

	// Restore the origin after the included file has been parsed
	p.zone.Origin = savedOrigin

	return nil
}

// handleGenerate processes the $GENERATE directive (BIND-compatible).
// Syntax: $GENERATE <start>-<stop>[/<step>] <lhs> [ttl] [class] <type> <rhs>
// The '$' character in lhs and rhs is replaced by the current iteration value.
// Modifiers: ${<offset>,<width>,<radix>} where offset is added to the iterator,
// width is zero-padded field width, and radix is d (decimal), o (octal), or x (hex).
func (p *parser) handleGenerate(line string, args []string) error {
	if len(args) < 4 {
		return fmt.Errorf("$GENERATE requires at least: range lhs type rhs")
	}

	// Parse range: start-stop or start-stop/step
	start, stop, step, err := parseGenerateRange(args[0])
	if err != nil {
		return fmt.Errorf("$GENERATE range: %w", err)
	}

	// Check iteration count against limit to prevent memory exhaustion
	// count = number of records = ((stop - start) / step) + 1
	if step > 0 {
		count := (stop-start)/step + 1
		if count < 0 || count > maxGenerateRecords {
			return fmt.Errorf("$GENERATE range too large: %d records (max %d)", count, maxGenerateRecords)
		}
	}

	// The template is taken verbatim from the source line. The args slice
	// comes from strings.Fields, which splits inside quoted character-strings,
	// so rejoining it collapsed whitespace runs ("a  b" became "a b") and
	// silently changed TXT values. The plain-record path is quote-aware
	// (parseFields), so a template must reach parseRecordOwned with its
	// original bytes (RFC 1035 §5.1); an inline comment is still stripped
	// downstream by parseRecordOwned, exactly as for plain records.
	template := templateAfterRange(line, args[0])
	if template == "" {
		template = strings.Join(args[1:], " ")
	}

	for i := start; i <= stop; i += step {
		expanded, err := expandGenerate(template, i)
		if err != nil {
			return fmt.Errorf("$GENERATE at iteration %d: %w", i, err)
		}
		// $GENERATE templates always carry an explicit owner (the lhs), so the
		// owner is never inherited.
		if err := p.parseRecordOwned(expanded, false); err != nil {
			return fmt.Errorf("$GENERATE at iteration %d: %w", i, err)
		}
	}

	return nil
}

// parseGenerateRange parses "start-stop" or "start-stop/step".
func parseGenerateRange(s string) (start, stop, step int, err error) {
	step = 1

	// Check for step
	slashIdx := strings.IndexByte(s, '/')
	if slashIdx >= 0 {
		stepVal, parseErr := strconv.Atoi(s[slashIdx+1:])
		if parseErr != nil {
			return 0, 0, 0, fmt.Errorf("invalid step %q: %w", s[slashIdx+1:], parseErr)
		}
		if stepVal <= 0 {
			return 0, 0, 0, fmt.Errorf("step must be positive, got %d", stepVal)
		}
		step = stepVal
		s = s[:slashIdx]
	}

	// Parse start-stop
	dashIdx := strings.IndexByte(s, '-')
	if dashIdx < 0 {
		return 0, 0, 0, fmt.Errorf("range must be start-stop, got %q", s)
	}

	start, err = strconv.Atoi(s[:dashIdx])
	if err != nil {
		return 0, 0, 0, fmt.Errorf("invalid start %q: %w", s[:dashIdx], err)
	}

	stop, err = strconv.Atoi(s[dashIdx+1:])
	if err != nil {
		return 0, 0, 0, fmt.Errorf("invalid stop %q: %w", s[dashIdx+1:], err)
	}

	if start > stop {
		return 0, 0, 0, fmt.Errorf("start (%d) must not exceed stop (%d)", start, stop)
	}

	// Guard: stop must not be close enough to math.MaxInt that the loop
	// counter overflows before the condition is checked. When i = math.MaxInt
	// and step > 0, i += step wraps to a negative number. Since any negative
	// int is ≤ stop, the condition i <= stop stays true forever → infinite loop.
	// Reject ranges where the last iteration would overflow: stop > MaxInt - step.
	if step > 0 && stop > math.MaxInt-step {
		return 0, 0, 0, fmt.Errorf("stop value (%d) is too large: last iteration would overflow int", stop)
	}

	return start, stop, step, nil
}

// templateAfterRange returns the part of a $GENERATE line that follows the
// range token, verbatim: no whitespace is normalized, so whitespace inside
// quoted character-strings reaches parseRecordOwned exactly as written
// (RFC 1035 §5.1). It skips the directive word — whose case is preserved in
// the source line — and the range token. An empty result means the tokens
// could not be located (not expected, since args derives from the same
// line); callers then fall back to the whitespace-normalizing field join.
func templateAfterRange(line, rangeTok string) string {
	rest := line
	if idx := strings.IndexAny(rest, " \t"); idx < 0 {
		return ""
	}
	rest = rest[strings.IndexAny(rest, " \t")+1:]
	rest = strings.TrimLeft(rest, " \t")
	if !strings.HasPrefix(rest, rangeTok) {
		return ""
	}
	rest = strings.TrimLeft(rest[len(rangeTok):], " \t")
	return rest
}

// expandGenerate replaces '$' tokens in a template with the iteration value.
// Supports bare '$' and the ${offset,width,radix} modifier syntax.
func expandGenerate(template string, iter int) (string, error) {
	var b strings.Builder
	b.Grow(len(template))

	for i := 0; i < len(template); i++ {
		if template[i] == '\\' && i+1 < len(template) {
			if template[i+1] != '$' {
				b.WriteByte(template[i])
			}
			i++
			b.WriteByte(template[i])
			continue
		}
		if template[i] != '$' {
			b.WriteByte(template[i])
			continue
		}

		// Check for ${offset,width,radix} modifier
		if i+1 < len(template) && template[i+1] == '{' {
			end := strings.IndexByte(template[i+2:], '}')
			if end >= 0 {
				modifier := template[i+2 : i+2+end]
				value, err := applyGenerateModifier(iter, modifier)
				if err != nil {
					return "", err
				}
				b.WriteString(value)
				i = i + 2 + end // skip past '}'
				continue
			}
		}

		// Bare '$' — replace with decimal value
		b.WriteString(strconv.Itoa(iter))
	}

	return b.String(), nil
}

// applyGenerateModifier handles ${offset,width,radix} syntax.
// offset: integer added to the iterator value
// width: minimum field width (zero-padded)
// radix: d=decimal, o=octal, x/X=lower/upper-case hex (default: d)
func applyGenerateModifier(iter int, modifier string) (string, error) {
	parts := strings.SplitN(modifier, ",", 3)

	offset := 0
	width := 0
	radix := "d"

	if len(parts) >= 1 && parts[0] != "" {
		v, err := strconv.Atoi(parts[0])
		if err != nil {
			return "", fmt.Errorf("invalid $GENERATE offset %q: %w", parts[0], err)
		}
		offset = v
	}
	if len(parts) >= 2 && parts[1] != "" {
		v, err := strconv.Atoi(parts[1])
		if err != nil {
			return "", fmt.Errorf("invalid $GENERATE width %q: %w", parts[1], err)
		}
		if v < 0 {
			return "", fmt.Errorf("invalid $GENERATE width %d", v)
		}
		width = v
	}
	if len(parts) >= 3 && parts[2] != "" {
		radix = parts[2] // "X" is upper-case hex
	}

	if offset > 0 && iter > math.MaxInt-offset {
		return "", fmt.Errorf("offset %d overflows iterator %d", offset, iter)
	}
	val := iter + offset

	var format string
	switch radix {
	case "n", "N":
		// BIND nibble widths include the dots between reversed hex digits.
		if val < 0 || width > 255 {
			return "", fmt.Errorf("invalid nibble value or width")
		}
		digits := fmt.Sprintf("%0*x", (width+1)/2, val)
		if radix == "N" {
			digits = strings.ToUpper(digits)
		}
		var out strings.Builder
		for i := len(digits) - 1; i >= 0; i-- {
			if out.Len() > 0 {
				out.WriteByte('.')
			}
			out.WriteByte(digits[i])
		}
		return out.String(), nil
	case "o":
		format = fmt.Sprintf("%%0%do", width)
	case "x":
		format = fmt.Sprintf("%%0%dx", width)
	case "X":
		format = fmt.Sprintf("%%0%dX", width)
	case "d":
		format = fmt.Sprintf("%%0%dd", width)
	default:
		return "", fmt.Errorf("invalid $GENERATE radix %q", radix)
	}

	return fmt.Sprintf(format, val), nil
}

// stripZoneComment strips a BIND-style ';' comment from line, ignoring
// semicolons that appear inside double-quoted strings or after a backslash
// escape. Per RFC 1035 §5.1, TXT/character-string RDATA can legitimately
// contain semicolons inside quotes.
func stripZoneComment(line string) string {
	inQuote := false
	escape := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escape {
			escape = false
			continue
		}
		if c == '\\' {
			escape = true
			continue
		}
		if c == '"' {
			inQuote = !inQuote
			continue
		}
		if c == ';' && !inQuote {
			return line[:i]
		}
	}
	return line
}

// hasUnterminatedQuote reports whether line (comment already stripped) ends
// inside a quoted string, using the same quote and escape rules as
// stripZoneComment.
func hasUnterminatedQuote(line string) bool {
	inQuote := false
	escape := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case escape:
			escape = false
		case c == '\\':
			escape = true
		case c == '"':
			inQuote = !inQuote
		}
	}
	return inQuote
}

// parseRecord parses a single resource record line, inferring owner-name
// inheritance from the current scanner line's leading whitespace. This wrapper
// preserves the historical signature for direct callers (tests). Production
// callers in the main parse loop use parseRecordOwned with an explicit
// inheritance flag, because for a parenthesized multi-line record the scanner
// is parked on the (usually indented) closing-paren line, not the record's
// opening line — reading scanner.Text() there would wrongly treat the whole
// record as a continuation and file it under the previous owner (breaking
// multi-line TXT/DKIM/SPF/DNSKEY/RRSIG records).
func (p *parser) parseRecord(line string) error {
	rawLine := p.scanner.Text()
	ownerInherited := len(rawLine) > 0 && (rawLine[0] == ' ' || rawLine[0] == '\t')
	return p.parseRecordOwned(line, ownerInherited)
}

// parseRecordOwned parses a single resource record line. ownerInherited is true
// when the record's opening line began with whitespace (RFC 1035 §5.1), meaning
// the owner name is inherited from the previous record rather than present on
// the line.
func (p *parser) parseRecordOwned(line string, ownerInherited bool) error {
	// Remove comments. A naive strings.Index(";") truncates RDATA inside
	// quoted strings (e.g. TXT records containing literal semicolons), so we
	// scan the line ourselves and ignore ';' that appears inside "..." or
	// after a backslash escape.
	line = stripZoneComment(line)

	line = strings.TrimSpace(line)
	if line == "" {
		return nil
	}
	if hasUnterminatedQuote(line) {
		return fmt.Errorf("unterminated quoted string")
	}

	// Split into fields
	fields, firstQuoted := parseRecordFields(line, ownerInherited)
	if len(fields) < 2 {
		return fmt.Errorf("invalid record format")
	}

	// Parse owner name, TTL, class, type, and rdata
	record := Record{
		Line:  p.lineNum,
		Class: "IN", // Default class
	}

	fieldIdx := 0

	// First field: owner name. RFC 1035 §5.1 says a line whose first
	// character is whitespace inherits the previous record's owner name.
	// ownerInherited is computed by the caller from the record's *opening*
	// line (not the scanner's current line, which for a multi-line record is
	// the closing-paren line).
	if !ownerInherited {
		// Line starts with owner name
		record.Name = fields[fieldIdx]
		fieldIdx++
		// Remember the owner as an absolute name: a later $ORIGIN or
		// $INCLUDE origin must not re-resolve an inherited owner.
		p.lastOwner = makeAbsolute(record.Name, p.zone.Origin)
	} else {
		// Continuation line - use last owner
		record.Name = p.lastOwner
	}

	// Look for TTL, Class, and Type in the next fields
	ttlSet := false
	for fieldIdx < len(fields) && !isType(fields[fieldIdx]) {
		field := fields[fieldIdx]

		// Check if it's a TTL
		if ttl, err := parseTTL(field); err == nil {
			record.TTL = ttl
			ttlSet = true
			fieldIdx++
			continue
		}

		// Check if it's a class
		if isClass(field) {
			record.Class = strings.ToUpper(field)
			fieldIdx++
			continue
		}

		// Neither a TTL, a class nor a type: an unsupported mnemonic (CSYNC,
		// NID, ...). Skipping it let a later token that happens to spell a type
		// (the `A` in a bitmap) become the record's type and the rest its RDATA.
		return fmt.Errorf("unknown record type or field %q", field)
	}

	// Next field should be the type
	if fieldIdx >= len(fields) {
		return fmt.Errorf("missing record type")
	}
	record.Type = canonicalTypeName(fields[fieldIdx])
	fieldIdx++

	// Remaining fields are RData. Domain names inside RDATA obey the same
	// rule as the owner name: a name that does not end in a dot is relative
	// to the current origin (RFC 1035 §5.1), so resolve them here — the
	// parser is the only place that knows the origin.
	//
	// Leaving them relative is not a cosmetic difference: Record.RData is the
	// text protocol.ParseRDataText turns into the served wire record, and that
	// parser has no origin, so it reads "target" as the root-relative name
	// "target.". A zone line `www IN CNAME target` was therefore answered as
	// "www.example.com. CNAME target." — a name in the root zone — instead of
	// target.example.com., and the same applied to NS/MX/SRV/SOA/PTR/DNAME
	// targets. Absolute names and "." are returned unchanged by makeAbsolute.
	if fieldIdx < len(fields) && fieldIdx != firstQuoted && fields[fieldIdx] == `\#` {
		// RFC 3597 octets are already absolute and have no presentation fields.
		record.RData = strings.Join(fields[fieldIdx:], " ")
		if rd := protocol.ParseRDataText(record.Type, record.RData); rd != nil {
			if _, raw := rd.(*protocol.RDataRaw); !raw {
				if text := rd.String(); sameWireData(rd, protocol.ParseRDataText(record.Type, text)) {
					record.RData = text
				}
			}
		}
	} else if fieldIdx < len(fields) {
		p.absolutizeRDataNames(record.Type, fields[fieldIdx:])
		// Character-string types (TXT/SPF/DKIM) carry a SEQUENCE of
		// character-strings (RFC 1035 §3.3.14), and parseFields has just
		// dropped the quotes that delimit them. Joining the bare fields leaves
		// `"first" "second"` and `"first second"` indistinguishable, and the
		// RDATA parser then packs the joined text as ONE string with an extra
		// space injected at each boundary — so the served record differs from
		// the zone file and a DKIM/SPF value split across strings is published
		// with a space inside it (RFC 6376 §3.6.1). Re-quote each field so the
		// stored text keeps the boundaries.
		if record.Type == "SVCB" || record.Type == "HTTPS" {
			for i := fieldIdx + 2; i < len(fields); i++ {
				if k, v, ok := strings.Cut(fields[i], "="); ok && !strings.HasPrefix(v, "\"") && strings.ContainsAny(v, " \t") {
					fields[i] = k + "=" + strconv.Quote(v)
				}
			}
		}
		quoteCharacterStringFields(record.Type, fields[fieldIdx:])
		normalizeSOATimers(record.Type, fields[fieldIdx:])
		record.RData = strings.Join(fields[fieldIdx:], " ")
	}

	// Use the zone default TTL only when no TTL field was present on the record.
	// An explicit TTL of 0 (RFC 2181 §8 — "do not cache") is a deliberate value
	// and must be preserved, not silently replaced by $TTL.
	//
	// Without a $TTL, RFC 1035 §5.1 gives the last stated TTL, and the first
	// records take the SOA minimum (what BIND does): a file with no $TTL used
	// to serve every record with TTL 0, i.e. uncacheable.
	implicit := false
	switch {
	case ttlSet:
		p.lastTTL, p.haveLastTTL = record.TTL, true
	case p.sawTTL || p.zone.DefaultTTL != 0:
		record.TTL = p.zone.DefaultTTL
	case p.haveLastTTL:
		record.TTL = p.lastTTL
	default:
		implicit = true
	}

	// The stored text is what protocol.ParseRDataText reads back to build the
	// served record, and a record it cannot parse is silently never answered.
	// Reject it here, at its line, as BIND does (`A 999.1.1.1`, an MX without a
	// preference, an empty A) instead of loading a zone that quietly lacks it.
	if protocol.ParseRDataText(record.Type, record.RData) == nil {
		if p.lenient {
			p.skipRecord(record, fmt.Sprintf("invalid RDATA %q", record.RData))
			return nil
		}
		return fmt.Errorf("invalid %s RDATA %q", record.Type, record.RData)
	}

	// Make name absolute and lowercase
	absName := strings.ToLower(makeAbsolute(record.Name, p.zone.Origin))

	// Keep Record.Name in step with the map key. Leaving the file's relative
	// owner ("ns1.sub") on the record while keying the map by the absolute
	// name broke every consumer that reads Record.Name instead of the key —
	// most visibly delegation glue, whose owner name then failed to match the
	// NS target and was dropped from the referral, leaving the child zone
	// unreachable.
	record.Name = absName
	if _, err := protocol.ParseName(absName); err != nil {
		if p.lenient {
			p.skipRecord(record, fmt.Sprintf("invalid owner name: %v", err))
			return nil
		}
		return fmt.Errorf("invalid owner name %q: %w", record.Name, err)
	}
	if p.lenient && record.Type == "SOA" && p.zone.SOA != nil {
		p.skipRecord(record, "multiple SOA records")
		return nil
	}

	// Store the record
	p.zone.Records[absName] = append(p.zone.Records[absName], record)
	if implicit {
		p.pendingTTL = append(p.pendingTTL, pendingTTL{name: absName, idx: len(p.zone.Records[absName]) - 1, nsIndex: len(p.zone.NS)})
	}

	// Handle special records
	if err := p.handleSpecialRecord(absName, record); err != nil {
		return err
	}

	return nil
}

// Keep RFC 3597 text when presentation would lose wire information,
// for example a literal dot inside an MX exchange label.
func sameWireData(a, b protocol.RData) bool {
	if b == nil || a.Len() != b.Len() {
		return false
	}
	x, y := make([]byte, a.Len()), make([]byte, b.Len())
	n, e := a.Pack(x, 0)
	m, f := b.Pack(y, 0)
	return e == nil && f == nil && bytes.Equal(x[:n], y[:m])
}

// characterStringRDataTypes lists the record types whose RDATA is a sequence of
// <character-string>s (RFC 1035 §3.3.14, RFC 6376 §3.6.1, RFC 7208 §3.3): each
// presentation field of these types is one character-string, so the stored text
// has to keep the quotes parseFields strips.
var characterStringRDataTypes = map[string]bool{
	"TXT": true, "SPF": true, "DKIM": true,
}

// quotedRDataFields describes the types that mix numbers, names and
// character-strings: the RDATA field count of the documented shape and which
// fields are character-strings. parseFields drops their quotes too, so a value
// with a space (`HINFO "a b" c`, a NAPTR regexp) would otherwise be stored as
// several fields.
var quotedRDataFields = map[string]struct {
	count int
	idx   []int
}{
	"HINFO": {2, []int{0, 1}}, "URI": {3, []int{2}}, "CAA": {3, []int{2}}, "NAPTR": {6, []int{2, 3, 4}},
}

// quoteCharacterStringFields re-quotes each RDATA field of a character-string
// record type in place, so a value spanning several strings keeps its string
// boundaries in the stored text that protocol.ParseRDataText reads back.
//
// Without it, `txt IN TXT "first" "second"` and `txt IN TXT "first second"`
// both store `first second`, and the served record carries ONE character-string
// with an extra space injected at the boundary instead of the two the operator
// wrote — which changes the published value for DKIM/SPF records that split a
// long value across strings.
//
// The escaping is quoteZoneCharacterString (writer.go), so a zone written by
// WriteZone and read back by this parser round-trips unchanged.
func quoteCharacterStringFields(rtype string, rdataFields []string) {
	if q, ok := quotedRDataFields[rtype]; ok {
		if len(rdataFields) != q.count {
			return
		}
		for _, i := range q.idx {
			rdataFields[i] = quoteZoneCharacterString(rdataFields[i])
		}
		return
	}
	if !characterStringRDataTypes[rtype] {
		return
	}
	for i, f := range rdataFields {
		rdataFields[i] = quoteZoneCharacterString(f)
	}
}

// normalizeSOATimers rewrites the refresh/retry/expire/minimum fields of an SOA
// from the BIND unit spelling (`3H 1H 1W 1D`) to plain seconds. The stored text
// is what protocol.ParseRDataText reads back, and it only knows seconds: left as
// written, the apex SOA RR could not be parsed and `SOA example.com.` was
// answered with an empty NOERROR.
func normalizeSOATimers(rtype string, rdataFields []string) {
	if rtype != "SOA" || len(rdataFields) != 7 {
		return
	}
	for i := 3; i < 7; i++ {
		if v, err := parseTTL(rdataFields[i]); err == nil {
			rdataFields[i] = strconv.FormatUint(uint64(v), 10)
		}
	}
}

// rdataNameFieldIndices lists, per record type, the zero-based positions of
// the domain-name fields in a record's RDATA field list, using the same layout
// protocol.ParseRDataText parses (that parser is what turns the stored text
// into the served wire record). Only types whose RDATA always contains a name
// at a fixed position are listed here; NAPTR, HIP and IPSECKEY are handled in
// absolutizeRDataNames because their name field is conditional or trailing.
var rdataNameFieldIndices = map[string][]int{
	"NS": {0}, "CNAME": {0}, "DNAME": {0}, "PTR": {0}, "NSEC": {0},
	"MX": {1}, "AFSDB": {1}, "KX": {1}, "SVCB": {1}, "HTTPS": {1},
	"SRV": {3}, "SOA": {0, 1}, "RP": {0, 1},
	"SIG": {7}, "RRSIG": {7},
}

// absolutizeRDataNames rewrites the domain-name fields of an already-split
// RDATA field list in place, resolving each relative name against the zone
// origin (RFC 1035 §5.1). Absolute names, "@" and "." are returned unchanged
// by makeAbsolute, so this is a no-op for them.
//
// The rewrite is index-based on the field list parseRecordOwned already built,
// so it cannot re-split the RDATA and shift the positions it is rewriting.
func (p *parser) absolutizeRDataNames(rtype string, rdataFields []string) {
	for _, idx := range rdataNameIndices(rtype, rdataFields) {
		rdataFields[idx] = makeAbsolute(rdataFields[idx], p.zone.Origin)
	}
}

// rdataNameIndices returns the positions of the domain-name fields in a
// record's RDATA field list.
func rdataNameIndices(rtype string, rdataFields []string) []int {
	if indices, ok := rdataNameFieldIndices[rtype]; ok {
		var in []int
		for _, idx := range indices {
			if idx >= 0 && idx < len(rdataFields) {
				in = append(in, idx)
			}
		}
		return in
	}
	switch rtype {
	case "NAPTR":
		// order pref flags service regexp replacement — the replacement
		// is last, but its index cannot be trusted blindly: parseFields
		// collapses a quoted regexp that contains a space into several
		// fields, which would shift the index and make this rewrite
		// corrupt the regexp instead of the name. Only rewrite the
		// documented shape.
		if len(rdataFields) == 6 {
			return []int{5}
		}
	case "IPSECKEY":
		// RFC 4025 §2.2: the gateway field (index 3) is a domain name
		// only for gateway type 3; types 0/1/2 are ".", IPv4 or IPv6.
		if len(rdataFields) >= 4 && strings.TrimLeft(rdataFields[1], "0") == "3" {
			return []int{3}
		}
	case "HIP":
		// RFC 8005 §6: everything after the HIT and public key is a
		// rendezvous-server domain name, a variable-length list.
		var in []int
		for i := 3; i < len(rdataFields); i++ {
			in = append(in, i)
		}
		return in
	}
	return nil
}

// handleSpecialRecord handles SOA and NS records specially.
func (p *parser) handleSpecialRecord(name string, record Record) error {
	switch record.Type {
	case "SOA":
		// F701: the zone has one SOA, at its apex (BIND: "SOA not at top of zone").
		if p.apex != "" && !strings.EqualFold(canonicalize(name), canonicalize(p.apex)) {
			return fmt.Errorf("SOA record for %s is not at the zone apex %s", name, p.apex)
		}
		if p.zone.SOA != nil {
			return fmt.Errorf("multiple SOA records for %s", name)
		}
		if err := p.parseSOA(name, record); err != nil {
			return fmt.Errorf("parsing SOA: %w", err)
		}
		// F731: an SOA before the first $ORIGIN names the apex; a later
		// $ORIGIN only starts a section of the zone.
		if p.apex == "" {
			p.apex = strings.ToLower(canonicalize(name))
		}
	case "NS":
		ns := NSRecord{
			Name:    name,
			TTL:     record.TTL,
			NSDName: makeAbsolute(record.RData, p.zone.Origin),
		}
		p.zone.NS = append(p.zone.NS, ns)
	}
	return nil
}

// parseSOA parses an SOA record's RData.
func (p *parser) parseSOA(name string, record Record) error {
	// SOA format: mname rname serial refresh retry expire minimum
	// Example: ns1.example.com. hostmaster.example.com. 2024010101 3600 900 604800 86400

	fields := parseFields(record.RData)
	if len(fields) < 7 {
		return fmt.Errorf("SOA record requires 7 fields, got %d", len(fields))
	}

	serial, err := strconv.ParseUint(fields[2], 10, 32)
	if err != nil {
		return fmt.Errorf("invalid serial: %w", err)
	}

	refresh, err := parseTTL(fields[3])
	if err != nil {
		return fmt.Errorf("invalid refresh: %w", err)
	}

	retry, err := parseTTL(fields[4])
	if err != nil {
		return fmt.Errorf("invalid retry: %w", err)
	}

	expire, err := parseTTL(fields[5])
	if err != nil {
		return fmt.Errorf("invalid expire: %w", err)
	}

	minimum, err := parseTTL(fields[6])
	if err != nil {
		return fmt.Errorf("invalid minimum: %w", err)
	}

	p.zone.SOA = &SOARecord{
		Name:    name,
		TTL:     record.TTL,
		MName:   makeAbsolute(fields[0], p.zone.Origin),
		RName:   makeAbsolute(fields[1], p.zone.Origin),
		Serial:  uint32(serial),
		Refresh: refresh,
		Retry:   retry,
		Expire:  expire,
		Minimum: minimum,
	}

	return nil
}

// parseFields splits a line into fields, handling quoted strings.
func parseFields(line string) []string {
	fields, _ := parseRecordFields(line, false)
	return fields
}

// Preserve the first quoted field index to distinguish a literal TXT
// character-string from an unquoted RFC 3597 marker.
func parseRecordFields(line string, ownerInherited bool) ([]string, int) {
	firstQuoted := -1
	var fields []string
	var current strings.Builder
	inQuotes := false
	escaped := false
	inlineQuote := false
	// Only character strings use these unquoted escapes. Keep the RFC 3597
	// marker and the separate SVCB escaping rules intact.
	textField := func() bool {
		start := 1
		if ownerInherited {
			start = 0
		}
		for j := start; j < len(fields); j++ {
			if isType(fields[j]) {
				return characterStringRDataTypes[strings.ToUpper(fields[j])]
			}
		}
		return false
	}

	for i := 0; i < len(line); {
		r, size := utf8.DecodeRuneInString(line[i:])
		if r == utf8.RuneError && size == 1 {
			// A byte that is not UTF-8 is data (a TXT value may carry any
			// octet); WriteRune would turn it into U+FFFD.
			current.WriteByte(line[i])
			escaped = false
			i++
			continue
		}
		i += size
		if escaped {
			escaped = false
			// RFC 1035 §5.1 \DDD: a decimal octet, not the digits themselves.
			if r >= '0' && r <= '9' && i+1 < len(line) && isDigit(line[i]) && isDigit(line[i+1]) {
				if v := int(r-'0')*100 + int(line[i]-'0')*10 + int(line[i+1]-'0'); v <= 255 {
					current.WriteByte(byte(v))
					i += 2
					continue
				}
			}
			current.WriteRune(r)
			continue
		}
		switch r {
		case '\\':
			if inQuotes || (i < len(line) && (isDigit(line[i]) || strings.ContainsRune(" \t;()\"", rune(line[i]))) && textField()) {
				escaped = true
			} else {
				current.WriteRune(r)
			}
		case '"':
			if inQuotes {
				// End of quoted string
				if !inlineQuote {
					fields = append(fields, current.String())
					current.Reset()
				}
				inQuotes = false
				inlineQuote = false
			} else {
				// Service parameters emitted by protocol use strconv.Quote.
				// Keep these quoted through export and decode them only in protocol.
				if strings.EqualFold(current.String(), "alpn=") || strings.EqualFold(current.String(), "dohpath=") {
					if quoted, err := strconv.QuotedPrefix(line[i-1:]); err == nil && strings.ContainsAny(quoted, "\\;() \t'\x60") {
						current.WriteString(quoted)
						i += len(quoted) - 1
						continue
					}
				}
				if firstQuoted < 0 {
					firstQuoted = len(fields)
				}
				if current.Len() > 0 {
					if strings.HasSuffix(current.String(), "=") {
						inlineQuote = true
					} else {
						fields = append(fields, current.String())
						current.Reset()
					}
				}
				inQuotes = true
			}
		case ' ', '\t':
			if inQuotes {
				current.WriteRune(r)
			} else {
				if current.Len() > 0 {
					fields = append(fields, current.String())
					current.Reset()
				}
			}
		case '(':
			// Ignore parentheses ONLY when they appear as zone-file
			// line-continuation markers, i.e. outside a quoted string.
			// A TXT record like `"v=spf1 include:(_spf.example) ~all"`
			// previously had the parens stripped — and worse, the `(`
			// flushed the in-progress quoted field early, yielding
			// "v=spf1 include:" followed by orphan tokens for "_spf...
			// ~all" outside any field. With this guard the parens stay
			// inside the quoted run as literal characters.
			if inQuotes {
				current.WriteRune(r)
				continue
			}
			if current.Len() > 0 {
				fields = append(fields, current.String())
				current.Reset()
			}
		case ')':
			if inQuotes {
				current.WriteRune(r)
			} else if current.Len() > 0 && textField() {
				fields = append(fields, current.String())
				current.Reset()
			}
		default:
			current.WriteRune(r)
		}
	}
	if escaped {
		current.WriteRune('\\')
	}

	if current.Len() > 0 {
		fields = append(fields, current.String())
	}

	return fields, firstQuoted
}

// isType checks if a field is a valid record type.
var recordTypes = map[string]bool{
	"A": true, "AAAA": true, "CNAME": true, "MX": true, "NS": true,
	"PTR": true, "SOA": true, "SRV": true, "TXT": true, "CAA": true,
	"DNSKEY": true, "DS": true, "CDNSKEY": true, "CDS": true, "NSEC": true, "RRSIG": true,
	"TLSA": true, "SSHFP": true, "SPF": true, "DKIM": true,
	"AFSDB": true, "APL": true, "CERT": true, "DHCID": true,
	"DNAME": true, "HINFO": true, "HIP": true, "IPSECKEY": true,
	"KEY": true, "KX": true, "LOC": true, "NAPTR": true,
	"NSEC3": true, "NSEC3PARAM": true, "OPENPGPKEY": true,
	"RP": true, "SIG": true, "TA": true,
	"SVCB": true, "HTTPS": true, "URI": true, "ZONEMD": true,
}

// canonicalTypeName upper-cases a record type and spells a TYPE<n> form of a
// type that has a mnemonic (TYPE1) with it (A), so one type has one name.
func canonicalTypeName(field string) string {
	upper := strings.ToUpper(field)
	if !recordTypes[upper] && isType(upper) {
		n, _ := strconv.ParseUint(upper[4:], 10, 16)
		return protocol.TypeString(uint16(n))
	}
	return upper
}

func isType(field string) bool {
	upper := strings.ToUpper(field)
	if recordTypes[upper] {
		return true
	}
	// RFC 3597 §5: TYPE<n> names a type with no mnemonic (its RDATA is `\# n hex`).
	if strings.HasPrefix(upper, "TYPE") {
		n, err := strconv.ParseUint(upper[4:], 10, 16)
		return err == nil && n != 0 && isDigit(upper[4])
	}
	return false
}

var recordClasses = map[string]bool{
	"IN": true, "CS": true, "CH": true, "HS": true,
}

// isClass checks if a field is a valid class.
func isClass(field string) bool {
	return recordClasses[strings.ToUpper(field)]
}

// parseTTL parses a TTL value: seconds, or a sequence of number+unit parts
// (S, M, H, D, W) such as 1h, 90m or the BIND combined form 1w2d3h4m5s.
func parseTTL(s string) (uint32, error) {
	s = strings.ToUpper(strings.TrimSpace(s))
	if s == "" {
		return 0, fmt.Errorf("empty TTL")
	}

	var total uint64
	for rest := s; rest != ""; {
		i := 0
		for i < len(rest) && isDigit(rest[i]) {
			i++
		}
		if i == 0 {
			return 0, fmt.Errorf("invalid TTL %q", s)
		}
		val, err := strconv.ParseUint(rest[:i], 10, 32)
		if err != nil {
			return 0, err
		}
		multiplier := uint64(1)
		rest = rest[i:]
		if rest != "" {
			switch rest[0] {
			case 'S':
			case 'M':
				multiplier = 60
			case 'H':
				multiplier = 3600
			case 'D':
				multiplier = 86400
			case 'W':
				multiplier = 604800
			default:
				return 0, fmt.Errorf("invalid TTL %q", s)
			}
			rest = rest[1:]
		}
		total += val * multiplier
		if total > 1<<32-1 {
			return 0, fmt.Errorf("TTL overflow: %q exceeds uint32 max", s)
		}
	}
	return uint32(total), nil
}

// Lookup finds records for a given name and type.
func (z *Zone) Lookup(name, rrtype string) []Record {
	z.mu.RLock()
	defer z.mu.RUnlock()
	return z.lookupLocked(name, rrtype)
}

// lookupLocked is the lock-free internal lookup.
func (z *Zone) lookupLocked(name, rrtype string) []Record {
	name = strings.ToLower(canonicalize(name))
	rrtype = strings.ToUpper(rrtype)

	var results []Record
	for _, record := range z.Records[name] {
		if recordTypeMatches(record.Type, rrtype) {
			results = append(results, record)
		}
	}
	return results
}

func recordTypeMatches(recordType, queryType string) bool {
	recordType = strings.ToUpper(recordType)
	queryType = strings.ToUpper(queryType)
	// QTYPE=ANY (RFC 1035 §3.2.3) requests every type at the name, so it
	// matches any record. Without this, an exact-name ANY query matched
	// nothing and the handler answered NODATA — telling the client the name
	// holds no data at all, and inviting it to cache that for the SOA
	// minimum, even though the name is fully populated. LookupWildcard
	// already special-cased ANY, so the wildcard and exact-match paths
	// disagreed on the same query.
	if queryType == "ANY" {
		return true
	}
	return recordType == queryType || (recordType == "DKIM" && queryType == "TXT")
}

// LookupAll finds all records for a given name.
func (z *Zone) LookupAll(name string) []Record {
	z.mu.RLock()
	defer z.mu.RUnlock()
	name = strings.ToLower(canonicalize(name))
	return cloneRecords(z.Records[name])
}

// GetDefaultTTL returns the zone's default TTL. Thread-safe.
func (z *Zone) GetDefaultTTL() uint32 {
	z.mu.RLock()
	defer z.mu.RUnlock()
	return z.DefaultTTL
}

// GetOrigin returns the zone's origin name. Thread-safe (Origin is set
// at construction and never mutated, but the method exists so callers
// don't reach into the struct field directly).
func (z *Zone) GetOrigin() string {
	return z.Origin
}

// RecordsByType returns all records matching the given type (case-insensitive).
// The returned slice is a copy and safe to use without holding the zone lock.
func (z *Zone) RecordsByType(rrtype string) []Record {
	z.mu.RLock()
	defer z.mu.RUnlock()
	rrtype = strings.ToUpper(rrtype)
	var results []Record
	for _, ownerRecords := range z.Records {
		for _, rec := range ownerRecords {
			if strings.ToUpper(rec.Type) == rrtype {
				results = append(results, rec)
			}
		}
	}
	return results
}

// NameExists returns true if the given name has any records in the zone.
// This is needed for wildcard matching — a name that exists but has no
// records of the requested type is NODATA, not a wildcard match.
func (z *Zone) NameExists(name string) bool {
	z.mu.RLock()
	defer z.mu.RUnlock()
	name = strings.ToLower(canonicalize(name))
	return len(z.Records[name]) > 0
}

// NodeExists reports whether name exists in this zone as a DNS node — either
// because it owns records, or because it is an empty non-terminal: a name
// with descendants but no records of its own (RFC 4592 §2.2.2).
//
// This is the existence test the negative-answer path needs, and NameExists is
// not it. Answering NXDOMAIN for an empty non-terminal claims that nothing at
// or below the name exists, which is false — and RFC 8020 resolvers take that
// claim literally, so a cached NXDOMAIN for "b.example.com" makes them refuse
// "a.b.example.com" too. A zone could make its own populated names
// unresolvable that way. The correct answer for an empty non-terminal is
// NODATA.
func (z *Zone) NodeExists(name string) bool {
	z.ensureENTIndex()
	z.mu.RLock()
	defer z.mu.RUnlock()
	return z.nodeExistsLocked(name)
}

// nodeExistsLocked is NodeExists without locking or index refresh. Callers
// must hold at least the read lock and must have called ensureENTIndex first.
func (z *Zone) nodeExistsLocked(name string) bool {
	name = strings.ToLower(canonicalize(name))
	if len(z.Records[name]) > 0 {
		return true
	}
	// The apex exists by definition — it is the zone cut this zone is named
	// for. A well-formed zone always carries an SOA there so the Records
	// lookup above would find it, but the closest-encloser search must not
	// depend on that: terminating it at the apex is what bounds the walk.
	if name == strings.ToLower(canonicalize(z.Origin)) {
		return true
	}
	_, ok := z.entNames[name]
	return ok
}

// ensureENTIndex rebuilds the empty-non-terminal set from the live zone.
// Called before taking the read lock, never while holding it.
//
// The set is rebuilt unconditionally. It was previously cached and considered
// fresh while `entBuiltFor == len(z.Records)`, but that compares an owner
// COUNT, not identity: a mutation pair that removes one owner and adds
// another (delete a.b.example.com., add y.c.example.com.) leaves the count
// unchanged while completely changing which names are empty non-terminals.
// Records is an exported field that transfer/DDNS code mutates directly, so
// no counter maintained here can see that change, and the stale set then
// produced DNSSEC negative proofs for names that no longer exist.
//
// Rebuilding costs one pass over the owner set — the same order of work the
// per-query NSEC walk (previousNodeLocked/nextNodeLocked) already performs —
// so the correctness win is free relative to the existing cost, and it is what
// the package documents: the proof is computed from the live zone because "a
// stale NSEC chain is worse than a slow one" (nsec.go).
func (z *Zone) ensureENTIndex() {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.rebuildENTIndexLocked()
}

// rebuildENTIndexLocked recomputes entNames. Must hold the write lock.
//
// Every owner name contributes its ancestors up to (not including) the origin;
// an ancestor that owns records is not an empty non-terminal and is left out,
// since nodeExistsLocked finds it in Records directly.
func (z *Zone) rebuildENTIndexLocked() {
	origin := strings.ToLower(canonicalize(z.Origin))
	ents := make(map[string]struct{})

	for owner := range z.Records {
		name := owner
		for {
			dot := strings.IndexByte(name, '.')
			if dot < 0 || dot+1 >= len(name) {
				break
			}
			name = name[dot+1:]
			if name == origin || !nameInZone(name, origin) {
				break
			}
			if _, seen := ents[name]; seen {
				// This ancestor chain was already walked from another owner.
				break
			}
			if len(z.Records[name]) == 0 {
				ents[name] = struct{}{}
			}
		}
	}

	z.entNames = ents
}

// zoneParent returns the parent of an absolute name. Only the root
// itself has no parent.
func zoneParent(name string) string {
	if name == "." {
		return ""
	}
	_, parent, ok := strings.Cut(name, ".")
	if !ok {
		return ""
	}
	if parent == "" {
		return "."
	}
	return parent
}

// LookupWildcard performs RFC 4592 wildcard matching for a query name.
// It is called only after an exact match has failed and the name does not
// exist in the zone (not a NODATA situation).
//
// Algorithm:
//  1. Starting from the query name, strip one label at a time from the left
//     to find the "closest encloser" — the longest ancestor that exists.
//  2. Check if *.closestEncloser exists in the zone.
//  3. If it does, return matching records with the wildcard owner name.
//
// Returns the matching records, the wildcard name used, and whether a match
// was found. The caller must rewrite the owner name to the original query name.
func (z *Zone) LookupWildcard(name, rrtype string) (records []Record, wildcardName string, found bool) {
	z.ensureENTIndex() // needs the read lock; must run before we take it
	z.mu.RLock()
	defer z.mu.RUnlock()

	name = strings.ToLower(canonicalize(name))
	rrtype = strings.ToUpper(rrtype)
	origin := strings.ToLower(z.Origin)

	// The query name must be within this zone
	if !nameInZone(name, origin) {
		return nil, "", false
	}

	// Step 1: find the closest encloser — the longest ancestor of the query
	// name that exists as a node, counting empty non-terminals.
	//
	// The loop used to keep climbing past existing ancestors until it found
	// SOME "*.ancestor", which is not what RFC 4592 §2.2.1 defines. With
	// "*.wild.example." and "deep.sub.wild.example." both in the zone, a query
	// for "x.deep.sub.wild.example." was answered from "*.wild.example." even
	// though its closest encloser is "deep.sub.wild.example." — the zone
	// manufactured answers for names it does not cover, where the correct
	// reply is NXDOMAIN.
	closestEncloser := ""
	current := name
	for {
		if current == origin || current == "." {
			break
		}
		parent := zoneParent(current)
		if parent == "" {
			break
		}
		if !nameInZone(parent, origin) {
			break
		}
		if z.nodeExistsLocked(parent) {
			closestEncloser = parent
			break
		}
		current = parent
	}
	if closestEncloser == "" {
		return nil, "", false
	}

	// Step 2: the source of synthesis is the wildcard at the closest encloser,
	// and nowhere else (RFC 4592 §2.2.1).
	wildcard := "*." + strings.TrimPrefix(closestEncloser, ".")
	recs, ok := z.Records[wildcard]
	if !ok || len(recs) == 0 {
		return nil, "", false
	}

	if rrtype == "" || rrtype == "ANY" {
		return cloneRecords(recs), wildcard, true
	}
	var matched []Record
	for _, r := range recs {
		if recordTypeMatches(r.Type, rrtype) {
			matched = append(matched, r)
		}
	}
	// Even if no records match the type, the wildcard name exists, so this is
	// a wildcard NODATA (not NXDOMAIN). Return found=true.
	return matched, wildcard, true
}

// FindDelegation checks if the query name crosses a delegation point
// (zone cut) within this zone. A delegation exists when an intermediate
// name between the zone apex and the query name has NS records.
//
// Per RFC 1034 §4.2.1, the zone apex NS records are NOT a delegation —
// they describe the zone's own nameservers.
//
// Returns the NS records at the delegation point, the delegation name,
// and whether a delegation was found.
func (z *Zone) FindDelegation(name string) (nsRecords []Record, delegationPoint string, found bool) {
	z.mu.RLock()
	defer z.mu.RUnlock()

	name = strings.ToLower(canonicalize(name))
	origin := strings.ToLower(z.Origin)

	// Query name must be within this zone
	if !nameInZone(name, origin) {
		return nil, "", false
	}

	// If the query is exactly the origin, no delegation is possible
	if name == origin {
		return nil, "", false
	}

	// Build the list of intermediate names from origin toward query name.
	// For example: query=a.b.example.com., origin=example.com.
	// intermediates = [b.example.com.]  (skip origin itself and query name)
	//
	// We walk from the query name upward to find names between it and the origin.
	var intermediates []string
	current := name
	for {
		parent := zoneParent(current)
		if parent == "" {
			break
		}
		if parent == origin {
			// current is one label beyond origin — this IS an intermediate
			intermediates = append(intermediates, current)
			break
		}
		intermediates = append(intermediates, current)
		current = parent
	}

	// Check intermediates from closest-to-origin first (most specific delegation wins).
	// Walk in reverse since intermediates are built from query toward origin.
	for i := len(intermediates) - 1; i >= 0; i-- {
		candidate := intermediates[i]
		// Skip the query name itself if it's the only intermediate
		if candidate == name {
			continue
		}
		for _, rec := range z.Records[candidate] {
			if strings.ToUpper(rec.Type) == "NS" {
				// Found a delegation point — collect all NS records
				var ns []Record
				for _, r := range z.Records[candidate] {
					if strings.ToUpper(r.Type) == "NS" {
						ns = append(ns, r)
					}
				}
				return ns, candidate, true
			}
		}
	}

	return nil, "", false
}

// FindDNAME searches for a DNAME record whose owner is a suffix of the given name.
// Per RFC 6672, a DNAME record at a superdomain synthesizes a CNAME for any
// subdomain beneath it.
//
// For example, with zone "example.com." and DNAME "example.com. DNAME bar.example.net.":
//   - Query "foo.example.com." matches the DNAME (owner "example.com." is a suffix)
//   - Synthesized CNAME target = "foo.bar.example.net."
//     (replace suffix "example.com." with "bar.example.net.")
//
// Returns the DNAME record, the synthesized CNAME target name, and whether found.
func (z *Zone) FindDNAME(name string) (dnameRecord Record, synthCNAMETarget string, found bool) {
	z.mu.RLock()
	defer z.mu.RUnlock()

	name = strings.ToLower(canonicalize(name))
	origin := strings.ToLower(z.Origin)

	// Name must be within this zone
	if name == origin || !nameInZone(name, origin) {
		return Record{}, "", false
	}

	// Walk parent names from most-specific to least-specific. A DNAME does
	// not synthesize for its owner name itself; it only applies below that
	// owner, so start at the query's immediate parent and include the origin.
	current := name
	for {
		parent := zoneParent(current)
		if parent == "" {
			break
		}
		for _, rec := range z.Records[parent] {
			if strings.ToUpper(rec.Type) == "DNAME" {
				// Synthesize CNAME target: replace DNAME owner suffix with target
				dnameOwner := parent
				synthTarget := strings.TrimSuffix(name, strings.TrimPrefix(dnameOwner, "."))
				if rec.RData != "." {
					synthTarget += rec.RData
				}
				rec.Name = parent
				return rec, synthTarget, true
			}
		}
		if parent == origin {
			break
		}
		current = parent
	}

	return Record{}, "", false
}

// FindGlue returns A and AAAA records for the given nameserver name
// if they exist within this zone (glue records).
func (z *Zone) FindGlue(nsName string) []Record {
	z.mu.RLock()
	defer z.mu.RUnlock()

	nsName = strings.ToLower(canonicalize(nsName))
	if !nameInZone(nsName, z.Origin) {
		return nil
	}
	var glue []Record
	for _, rec := range z.Records[nsName] {
		t := strings.ToUpper(rec.Type)
		if t == "A" || t == "AAAA" {
			glue = append(glue, rec)
		}
	}
	return glue
}

// Validate checks the zone for required records and consistency.
func (z *Zone) Validate() error {
	if err := z.ValidateStructure(); err != nil {
		return err
	}
	return z.checkCNAMEExclusive()
}

// ValidateStored checks a zone parsed with ParseStored. A missing origin,
// SOA or apex NS is still an error, but a name holding a CNAME next to other
// data, which earlier releases accepted and stored, is returned as a warning
// so the node keeps the zone instead of failing to restore its state.
func (z *Zone) ValidateStored() (warning string, err error) {
	if err := z.ValidateStructure(); err != nil {
		return "", err
	}
	if err := z.checkCNAMEExclusive(); err != nil {
		return err.Error(), nil
	}
	return "", nil
}

// ValidateStructure checks that the zone has an origin, an SOA and an apex
// NS set.
func (z *Zone) ValidateStructure() error {
	if z.Origin == "" || z.Origin == "." {
		return fmt.Errorf("zone %q: has no origin", z.Origin)
	}

	if z.SOA == nil {
		return fmt.Errorf("zone %q: missing SOA record", z.Origin)
	}

	// The apex must carry the zone's NS set (RFC 1034). Records is the source
	// of truth (the same principle the writer and the zone API follow, F715):
	// z.NS also lists delegation NS, so counting it let a file with no apex NS
	// but any delegation NS pass this check — and WriteZone's apex fallback
	// then persisted the delegation's nameserver as an apex NS on the next
	// mutation. Programmatically built zones whose apex NS live only in z.NS
	// stay valid: their entries carry the apex as Name.
	hasApexNS := false
	for _, rec := range z.Records[z.Origin] {
		if strings.EqualFold(rec.Type, "NS") {
			hasApexNS = true
			break
		}
	}
	if !hasApexNS {
		for _, ns := range z.NS {
			if ns.Name != "" && strings.EqualFold(canonicalize(ns.Name), canonicalize(z.Origin)) {
				hasApexNS = true
				break
			}
		}
	}
	if !hasApexNS {
		return fmt.Errorf("zone %q: missing NS records", z.Origin)
	}
	return nil
}

// checkCNAMEExclusive refuses a name that holds a CNAME and other data.
func (z *Zone) checkCNAMEExclusive() error {
	// A name with a CNAME holds no other data (RFC 1034 §3.6.2, RFC 2181
	// §10.1) apart from the DNSSEC records that sign it; BIND refuses to load
	// such a zone ("CNAME and other data"). The records API enforces the same.
	for name, recs := range z.Records {
		hasCNAME := false
		other := ""
		for _, rec := range recs {
			switch strings.ToUpper(rec.Type) {
			case "CNAME":
				hasCNAME = true
			case "RRSIG", "NSEC":
			default:
				other = rec.Type
			}
		}
		if hasCNAME && other != "" {
			return fmt.Errorf("zone %q: %s has a CNAME and other data (%s)", z.Origin, name, other)
		}
	}

	return nil
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
