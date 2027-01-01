package transfer

import (
	"context"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/util"
	"github.com/nothingdns/nothingdns/internal/zone"
)

// IXFRRequest represents an IXFR request
// Wire format: Question section with QTYPE=IXFR, QCLASS=IN
// Plus an SOA record in the Authority section with client's current serial
type IXFRRequest struct {
	ZoneName     string
	ClientIP     net.IP
	ClientSerial uint32 // Client's current SOA serial
}

// IXFRResponse represents an IXFR response
// Wire format: Difference sequences per RFC 1995:
//  1. If server serial <= client serial: single SOA (no changes)
//  2. If server has history: sequences of changes
//  3. If no history: full AXFR format
type IXFRResponse struct {
	ZoneName  string
	Records   []*protocol.ResourceRecord
	IsAXFR    bool   // True if fell back to full AXFR
	OldSerial uint32 // Client's original serial
	NewSerial uint32 // Server's current serial
}

// IXFRJournalEntry represents a single change to the zone
type IXFRJournalEntry struct {
	// OldSerial is the SOA serial BEFORE this change. It is the entry's
	// lower bound: a client at this serial is covered by the entry, a client
	// at anything older is not. generateIncrementalIXFR needs it to decide
	// whether the oldest retained entry is the client's next version (a delta
	// is correct) or a much later one (a delta would corrupt the secondary).
	// 0 is a legitimate serial, so a journal restored from the store — which
	// does not persist this field — degrades to "unknown" and safely falls
	// back to a full AXFR rather than serving a wrong delta.
	OldSerial uint32 // SOA serial before this change
	Serial    uint32 // SOA serial after this change
	Added     []zone.RecordChange
	Deleted   []zone.RecordChange
	Timestamp time.Time
}

// IXFRServer handles IXFR requests
// RFC 1995 - Incremental Zone Transfer in DNS
type IXFRServer struct {
	axfrServer     *AXFRServer // For AXFR fallback
	zones          map[string]*zone.Zone
	journals       map[string][]*IXFRJournalEntry // zone name -> journal entries (in-memory cache)
	journalsMu     sync.RWMutex                   // Protects journals map
	journalStore   JournalStore                   // Optional persistent storage
	maxJournalSize int                            // Maximum entries per zone

	// journalEnds holds, for each zone DropStaleJournals has seen, the serial
	// its journal ends at (nil: no entries). Protected by recordMu.
	journalEnds map[string]*uint32
	// recordMu serializes adding to and dropping journals, disk included. It
	// is taken before journalsMu, which transfers need and is never held
	// during disk access.
	recordMu sync.Mutex
	drops    uint64 // journals dropped so far; protected by journalsMu
}

// NewIXFRServer creates a new IXFR server
func NewIXFRServer(axfrServer *AXFRServer) *IXFRServer {
	if axfrServer == nil {
		axfrServer = NewAXFRServer(nil)
	}
	return &IXFRServer{
		axfrServer:     axfrServer,
		zones:          axfrServer.zones,
		journals:       make(map[string][]*IXFRJournalEntry),
		maxJournalSize: 100, // Default: keep last 100 changes
		journalEnds:    make(map[string]*uint32),
	}
}

// SetJournalStore sets the persistent journal store.
// If a store is set, journal entries are persisted to disk.
// If nil, only in-memory storage is used.
func (s *IXFRServer) SetJournalStore(store JournalStore) {
	s.journalStore = store
}

// SetMaxJournalSize sets the maximum number of journal entries per zone
func (s *IXFRServer) SetMaxJournalSize(size int) {
	if s == nil || size <= 0 {
		return
	}
	s.journalsMu.Lock()
	s.maxJournalSize = size
	s.journalsMu.Unlock()
}

// RecordChange records a zone change for IXFR
// Called whenever a zone is modified
func (s *IXFRServer) RecordChange(zoneName string, oldSerial, newSerial uint32, added, deleted []zone.RecordChange) {
	if s == nil {
		return
	}
	zoneName = strings.ToLower(zoneName)

	entry := &IXFRJournalEntry{
		OldSerial: oldSerial,
		Serial:    newSerial,
		Added:     append([]zone.RecordChange(nil), added...),
		Deleted:   append([]zone.RecordChange(nil), deleted...),
		Timestamp: time.Now(),
	}

	// Held until the entry is stored, so DropStaleJournals cannot run between.
	s.recordMu.Lock()
	defer s.recordMu.Unlock()
	// After a start the earlier entries are on disk only. Without them, the
	// first change would leave a journal of one entry in memory.
	var stored []*IXFRJournalEntry
	s.journalsMu.RLock()
	known := len(s.journals[zoneName]) > 0
	s.journalsMu.RUnlock()
	if !known && s.journalStore != nil {
		var err error
		if stored, err = s.journalStore.LoadEntries(zoneName); err != nil {
			util.Warnf("ixfr: failed to load journal from store: %v", err)
		}
	}
	s.journalsMu.Lock()
	if s.journals == nil {
		s.journals = make(map[string][]*IXFRJournalEntry)
	}
	if len(s.journals[zoneName]) == 0 && len(stored) > 0 {
		s.journals[zoneName] = stored
	}
	if s.maxJournalSize <= 0 {
		s.maxJournalSize = 100
	}
	// Dynamic updates are journaled from a queue and API edits at once, so an
	// entry can come after that of a later change. Keep them in serial order,
	// else the journal has a gap there for good.
	journal := s.journals[zoneName]
	at := len(journal)
	for at > 0 && journal[at-1] != nil && serialIsNewer(journal[at-1].Serial, newSerial) {
		at--
	}
	// A copy: a transfer may be reading the old slice.
	s.journals[zoneName] = slices.Concat(journal[:at], []*IXFRJournalEntry{entry}, journal[at:])

	// Trim journal if too large
	if len(s.journals[zoneName]) > s.maxJournalSize {
		s.journals[zoneName] = s.journals[zoneName][len(s.journals[zoneName])-s.maxJournalSize:]
	}
	s.journalsMu.Unlock()
	if s.journalEnds == nil {
		s.journalEnds = make(map[string]*uint32)
	}
	// Entries of concurrent changes can arrive in another order; the journal
	// reaches as far as the newest one.
	if end := s.journalEnds[zoneName]; end == nil || serialIsNewer(newSerial, *end) {
		s.journalEnds[zoneName] = &newSerial
	}

	// Persist to journal store if configured
	if s.journalStore != nil {
		if err := s.journalStore.SaveEntry(zoneName, entry); err != nil {
			util.Warnf("ixfr: failed to persist journal entry: %v", err)
		}
	}
}

// DropStaleJournals forgets the journal of every zone whose serial went back
// behind it (deleted and created again, an older zone file loaded) and of every
// zone that is gone. serials holds the current serial of each zone by lower-case
// origin; call it after every change of the zones.
//
// Journal entries are matched by serial alone. Once a zone that went back
// reaches the journaled serials again, by other changes, the entries describe
// another history, and a secondary that was sent them ended up with a different
// zone at the primary's serial (F961).
func (s *IXFRServer) DropStaleJournals(serials map[string]uint32) {
	if s == nil {
		return
	}
	s.recordMu.Lock()
	defer s.recordMu.Unlock()
	if s.journalEnds == nil {
		s.journalEnds = make(map[string]*uint32)
	}
	for zoneName, serial := range serials {
		end, seen := s.journalEnds[zoneName]
		if !seen {
			// First look at this zone: its journal may be on disk only.
			if s.journalStore != nil {
				entries, err := s.journalStore.LoadEntries(zoneName)
				if err != nil {
					util.Warnf("ixfr: failed to load journal from store: %v", err)
					continue
				}
				if len(entries) > 0 {
					end = &entries[len(entries)-1].Serial
				}
			}
			s.journalEnds[zoneName] = end
		}
		if end != nil && serialIsNewer(*end, serial) {
			s.dropJournalLocked(zoneName)
		}
	}
	for zoneName := range s.journalEnds {
		if _, ok := serials[zoneName]; !ok {
			s.dropJournalLocked(zoneName)
		}
	}
}

// dropJournalLocked removes a zone's journal from memory and from the store.
// If the store fails, the zone is looked at again on the next call. The caller
// holds recordMu.
func (s *IXFRServer) dropJournalLocked(zoneName string) {
	if s.journalStore != nil {
		if err := s.journalStore.Truncate(zoneName, 0); err != nil {
			util.Warnf("ixfr: failed to remove the outdated journal of %s: %v", zoneName, err)
			return
		}
	}
	delete(s.journalEnds, zoneName)
	// After the store, so a transfer that read the store before cannot put the
	// journal back.
	s.journalsMu.Lock()
	delete(s.journals, zoneName)
	s.drops++
	s.journalsMu.Unlock()
}

// HandleIXFR handles an IXFR request message
// Returns the IXFR response records
func (s *IXFRServer) HandleIXFR(req *protocol.Message, clientIP net.IP) ([]*protocol.ResourceRecord, error) {
	records, _, err := s.HandleIXFRWithKey(req, clientIP)
	return records, err
}

// HandleIXFRWithKey is HandleIXFR that also returns the TSIG key that
// authenticated the request (nil for an unsigned request). Callers must sign
// the response stream with it (RFC 8945 §5.3.1, F313).
func (s *IXFRServer) HandleIXFRWithKey(req *protocol.Message, clientIP net.IP) ([]*protocol.ResourceRecord, *TSIGKey, error) {
	if s == nil || s.axfrServer == nil {
		return nil, nil, fmt.Errorf("IXFR server is nil")
	}

	// Check if client is allowed (delegate to AXFR server)
	if !s.axfrServer.IsAllowed(clientIP) {
		return nil, nil, fmt.Errorf("client %s not authorized for IXFR", clientIP)
	}

	// Validate request
	if req == nil {
		return nil, nil, fmt.Errorf("IXFR request is nil")
	}
	if len(req.Questions) != 1 {
		return nil, nil, fmt.Errorf("IXFR requires exactly one question")
	}

	question := req.Questions[0]
	if question == nil || question.Name == nil {
		return nil, nil, fmt.Errorf("IXFR question is invalid")
	}
	if question.QType != protocol.TypeIXFR {
		return nil, nil, fmt.Errorf("invalid query type for IXFR: %d", question.QType)
	}

	zoneName := question.Name.String()

	// Get the zone
	s.axfrServer.zonesMu.RLock()
	z, ok := s.zones[strings.ToLower(zoneName)]
	s.axfrServer.zonesMu.RUnlock()
	if !ok {
		return nil, nil, fmt.Errorf("zone %s not found", zoneName)
	}

	if z == nil {
		return nil, nil, fmt.Errorf("zone is nil")
	}
	z.RLock()
	hasSOA := z.SOA != nil
	z.RUnlock()
	if !hasSOA {
		return nil, nil, fmt.Errorf("zone has no SOA record")
	}

	// Verify TSIG — if keyStore has keys, TSIG is required
	var tsigKey *TSIGKey
	if s.axfrServer.keyStore != nil && s.axfrServer.keyStore.HasKeys() {
		if !hasTSIG(req) {
			return nil, nil, fmt.Errorf("TSIG authentication required for IXFR")
		}
		keyName, err := getTSIGKeyName(req)
		if err != nil {
			return nil, nil, fmt.Errorf("getting TSIG key name: %w", err)
		}

		key, ok := s.axfrServer.keyStore.GetKey(keyName)
		if !ok {
			return nil, nil, fmt.Errorf("TSIG key not found: %s", keyName)
		}

		if err := s.axfrServer.keyStore.ValidateKeySource(keyName, clientIP); err != nil {
			return nil, nil, fmt.Errorf("TSIG client IP check failed: %w", err)
		}

		if err := VerifyMessage(req, key, nil); err != nil {
			return nil, nil, fmt.Errorf("TSIG verification failed: %w", err)
		}
		tsigKey = key
	} else if hasTSIG(req) {
		// TSIG was provided but we have no keys to verify it — reject
		return nil, nil, fmt.Errorf("TSIG key not found")
	}

	// One zone read lock covers the serial decision and the generated
	// answer, so a concurrent update can neither be half-seen nor make the
	// answer's SOA disagree with the serial it was chosen for (F413).
	z.RLock()
	defer z.RUnlock()
	if z.SOA == nil {
		return nil, nil, fmt.Errorf("zone has no SOA record")
	}

	// Extract client serial from Authority section (SOA record)
	clientSerial, haveClientSOA := s.extractClientSerialOK(req)
	if !haveClientSOA {
		return nil, nil, fmt.Errorf("IXFR request requires an SOA in the authority section")
	}
	serverSerial := z.SOA.Serial

	// If client is up to date (server == client), return single SOA.
	// RFC 1982 serial arithmetic: serialIsNewer(server, client) is true
	// only when the server has strictly newer data. Its negation covers
	// two cases that must NOT be conflated:
	//   1. server == client          → client is up-to-date, send single SOA.
	//   2. client is newer than server → server is BEHIND the client (real-world
	//      condition: secondary misconfiguration, stale zone, client clock
	//      skew). Sending a single SOA here would falsely tell the client
	//      it's up-to-date, causing the stale zone to persist silently.
	//      Fall back to AXFR so the client gets a consistent snapshot.
	if serverSerial == clientSerial {
		records, err := s.generateSingleSOA(z)
		return records, tsigKey, err
	}
	if serialIsNewer(clientSerial, serverSerial) {
		// Server is behind the client: refuse the IXFR delta (we can't
		// produce a correct forward-difference) and force a full AXFR.
		records, err := s.axfrServer.generateAXFRRecordsLocked(z)
		return records, tsigKey, err
	}

	// Try to generate incremental changes
	records, err := s.generateIncrementalIXFR(z, clientSerial)
	if err != nil {
		// Fall back to AXFR
		records, err = s.axfrServer.generateAXFRRecordsLocked(z)
		return records, tsigKey, err
	}

	return records, tsigKey, nil
}

// extractClientSerial extracts the client's SOA serial from the IXFR request
// Per RFC 1995, client includes an SOA record in the Authority section
func (s *IXFRServer) extractClientSerial(req *protocol.Message) uint32 {
	serial, _ := s.extractClientSerialOK(req)
	return serial
}

// extractClientSerialOK distinguishes a valid serial zero from a malformed
// IXFR request that omitted its required authority-section SOA.
func (s *IXFRServer) extractClientSerialOK(req *protocol.Message) (uint32, bool) {
	if req == nil {
		return 0, false
	}
	for _, rr := range req.Authorities {
		if rr == nil {
			continue
		}
		if rr.Type == protocol.TypeSOA {
			if soaData, ok := rr.Data.(*protocol.RDataSOA); ok {
				return soaData.Serial, true
			}
		}
	}
	return 0, false
}

// generateSingleSOA generates a response with just the SOA record
// Used when client is already up to date. The caller holds z's read lock.
func (s *IXFRServer) generateSingleSOA(z *zone.Zone) ([]*protocol.ResourceRecord, error) {
	origin, err := protocol.ParseName(z.Origin)
	if err != nil {
		return nil, fmt.Errorf("parsing zone origin: %w", err)
	}

	soaRR, err := s.axfrServer.createSOARR(z.SOA, origin)
	if err != nil {
		return nil, fmt.Errorf("creating SOA record: %w", err)
	}

	return []*protocol.ResourceRecord{soaRR}, nil
}

// generateIncrementalIXFR generates incremental changes between client and
// server serials. The caller holds z's read lock (it reads z.SOA).
func (s *IXFRServer) generateIncrementalIXFR(z *zone.Zone, clientSerial uint32) ([]*protocol.ResourceRecord, error) {
	zoneName := strings.ToLower(z.Origin)

	s.journalsMu.RLock()
	journal := s.journals[zoneName]
	drops := s.drops
	s.journalsMu.RUnlock()

	if len(journal) == 0 && s.journalStore != nil {
		// Try loading from persistent journal store
		entries, err := s.journalStore.LoadEntries(zoneName)
		if err != nil {
			util.Warnf("ixfr: failed to load journal from store: %v", err)
		} else if len(entries) > 0 {
			journal = entries
			s.journalsMu.Lock()
			// Unless it was dropped, or added to, meanwhile.
			if s.drops == drops && len(s.journals[zoneName]) == 0 {
				s.journals[zoneName] = entries
			}
			s.journalsMu.Unlock()
		}
	}

	if len(journal) == 0 {
		return nil, ErrNoJournal
	}

	// Find the starting point in the journal. Use RFC 1982 serial-number
	// comparison rather than plain unsigned '>' so journal lookup behaves
	// correctly across the 2^32 serial wraparound.
	startIdx := -1
	for i, entry := range journal {
		if entry == nil {
			return nil, fmt.Errorf("journal entry %d is nil", i)
		}
		if serialIsNewer(entry.Serial, clientSerial) {
			startIdx = i
			break
		}
	}

	if startIdx == -1 {
		return nil, fmt.Errorf("client serial %d not in journal range", clientSerial)
	}
	if err := journalCovers(journal, startIdx, clientSerial, z); err != nil {
		return nil, err
	}

	origin, err := protocol.ParseName(z.Origin)
	if err != nil {
		return nil, fmt.Errorf("parsing zone origin: %w", err)
	}

	var records []*protocol.ResourceRecord

	// Add initial SOA with server serial
	soaRR, err := s.axfrServer.createSOARR(z.SOA, origin)
	if err != nil {
		return nil, err
	}
	records = append(records, soaRR)

	// Process each journal entry. Per RFC 1995 §4 the IXFR diff body is a
	// sequence of (old-SOA, deleted-RRs, new-SOA, added-RRs) blocks. The
	// "old-SOA" carries the serial of the version BEFORE this diff, and the
	// "new-SOA" carries the serial AFTER the diff. The first diff's old-SOA
	// uses clientSerial; subsequent diffs use the previous journal entry's
	// serial as their old-SOA value.
	for i := startIdx; i < len(journal); i++ {
		entry := journal[i]
		if entry == nil {
			return nil, fmt.Errorf("journal entry %d is nil", i)
		}

		var prevSerial uint32
		if i == startIdx {
			prevSerial = clientSerial
		} else {
			prevSerial = journal[i-1].Serial
		}

		// Old SOA — opens this diff block.
		prevSOA := s.createSOAWithSerial(z.SOA, origin, prevSerial)
		records = append(records, prevSOA)

		// Add deleted records
		for _, del := range entry.Deleted {
			rr, err := s.changeToRR(del)
			if err != nil {
				return nil, fmt.Errorf("journaled deletion of %s/%d: %w", del.Name, del.Type, err)
			}
			records = append(records, rr)
		}

		// New SOA — closes this diff block with the post-update serial.
		newSOA := s.createSOAWithSerial(z.SOA, origin, entry.Serial)
		records = append(records, newSOA)

		// Add added records
		for _, add := range entry.Added {
			rr, err := s.changeToRR(add)
			if err != nil {
				return nil, fmt.Errorf("journaled addition of %s/%d: %w", add.Name, add.Type, err)
			}
			records = append(records, rr)
		}
	}

	// Add final SOA
	records = append(records, soaRR)

	return records, nil
}

// journalCovers returns nil when the journal entries from startIdx on, the
// first one newer than clientSerial, describe the whole change from the
// client's version to z's current one. Otherwise a delta would leave the
// secondary at the current serial with a different zone, and only a full zone
// is a correct answer (RFC 1995 §4). The caller holds z's read lock.
//
// Only Dynamic DNS updates and record edits through the API are journaled, so
// a change of the SOA fields or a zone-file reload leaves a gap, and old
// entries are trimmed. The entries must therefore
// start at the client's serial, each continue where the one before it ended
// (F945), and end at the serial the response announces (F225).
func journalCovers(journal []*IXFRJournalEntry, startIdx int, clientSerial uint32, z *zone.Zone) error {
	// The digest of a ZONEMD record changes with every update (RFC 8976 §3)
	// but is not journaled: the secondary would keep the old one (F947).
	if z.ZONEMD != nil {
		return fmt.Errorf("the journal does not hold the changes of the ZONEMD record")
	}
	serial := clientSerial
	for i, entry := range journal[startIdx:] {
		if entry == nil {
			return fmt.Errorf("journal entry %d is nil", startIdx+i)
		}
		if entry.OldSerial != serial {
			return fmt.Errorf("journal has no change from serial %d to %d", serial, entry.OldSerial)
		}
		serial = entry.Serial
	}
	if serial != z.SOA.Serial {
		return fmt.Errorf("journal ends at serial %d, zone is at %d", serial, z.SOA.Serial)
	}
	return nil
}

// createSOAWithSerial creates an SOA record with a specific serial number
func (s *IXFRServer) createSOAWithSerial(soa *zone.SOARecord, origin *protocol.Name, serial uint32) *protocol.ResourceRecord {
	mname, merr := protocol.ParseName(soa.MName)
	if merr != nil {
		mname = protocol.NewName([]string{}, true)
	}
	rname, rerr := protocol.ParseName(soa.RName)
	if rerr != nil {
		rname = protocol.NewName([]string{}, true)
	}

	soaData := &protocol.RDataSOA{
		MName:   mname,
		RName:   rname,
		Serial:  serial,
		Refresh: soa.Refresh,
		Retry:   soa.Retry,
		Expire:  soa.Expire,
		Minimum: soa.Minimum,
	}

	return &protocol.ResourceRecord{
		Name:  origin,
		Type:  protocol.TypeSOA,
		Class: protocol.ClassIN,
		TTL:   soa.TTL,
		Data:  soaData,
	}
}

// changeToRR converts a RecordChange to a ResourceRecord
func (s *IXFRServer) changeToRR(change zone.RecordChange) (*protocol.ResourceRecord, error) {
	owner, err := protocol.ParseName(change.Name)
	if err != nil {
		return nil, err
	}

	rdata, err := parseRData(change.Type, change.RData)
	if err != nil {
		return nil, err
	}

	return &protocol.ResourceRecord{
		Name:  owner,
		Type:  change.Type,
		Class: protocol.ClassIN,
		TTL:   change.TTL,
		Data:  rdata,
	}, nil
}

// IXFRClient represents an IXFR client
type IXFRClient struct {
	server   string          // Server address (host:port)
	keyStore *KeyStore       // TSIG keys for authentication
	timeout  time.Duration   // Connection timeout
	ctx      context.Context // ends the transfers when done; never nil
	// loneSOAEnds completes the transfer at a message that holds only an SOA
	// not newer than the client's. Such a message is the up-to-date answer
	// (RFC 1995 §2), but could also open a full zone sent one record per
	// message; only a caller with no use for that zone may set it.
	loneSOAEnds bool
}

// withIXFRLoneSOAEnds sets loneSOAEnds.
func withIXFRLoneSOAEnds() IXFROption {
	return func(c *IXFRClient) { c.loneSOAEnds = true }
}

// withIXFRContext ends the client's transfers when ctx is done.
func withIXFRContext(ctx context.Context) IXFROption {
	return func(c *IXFRClient) { c.ctx = ctx }
}

// IXFROption configures the IXFR client
type IXFROption func(*IXFRClient)

// WithIXFRTimeout sets the connection timeout
func WithIXFRTimeout(timeout time.Duration) IXFROption {
	return func(c *IXFRClient) {
		c.timeout = timeout
	}
}

// WithIXFRKeyStore sets the TSIG key store
func WithIXFRKeyStore(ks *KeyStore) IXFROption {
	return func(c *IXFRClient) {
		c.keyStore = ks
	}
}

// NewIXFRClient creates a new IXFR client
func NewIXFRClient(server string, opts ...IXFROption) *IXFRClient {
	c := &IXFRClient{
		server:   server,
		keyStore: NewKeyStore(),
		timeout:  30 * time.Second,
		ctx:      context.Background(),
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// Transfer requests an incremental zone transfer from the server
// currentSerial is the client's current SOA serial
func (c *IXFRClient) Transfer(zoneName string, currentSerial uint32, key *TSIGKey) ([]*protocol.ResourceRecord, error) {
	// Build IXFR request message
	req, err := c.buildIXFRRequest(zoneName, currentSerial, key)
	if err != nil {
		return nil, fmt.Errorf("building IXFR request: %w", err)
	}

	// Connect to server via TCP
	conn, release, err := dialTransfer(c.ctx, c.server, c.timeout)
	if err != nil {
		return nil, err
	}
	defer release()

	// Send request
	if err := c.sendMessage(conn, req); err != nil {
		return nil, fmt.Errorf("sending IXFR request: %w", err)
	}

	// Receive response records. With a key, the response stream is bound to
	// this request's TSIG MAC (RFC 8945 §4.3.3, F314).
	var requestMAC []byte
	if key != nil {
		if requestMAC, err = TSIGRequestMAC(req); err != nil {
			return nil, fmt.Errorf("reading IXFR request MAC: %w", err)
		}
	}
	records, err := c.receiveIXFRResponseForRequest(conn, req.Header.ID, key, currentSerial, requestMAC)
	if err != nil {
		return nil, fmt.Errorf("receiving IXFR response: %w", err)
	}
	// A master is authoritative only for the requested zone (F217).
	if err := checkTransferInZone(req.Questions[0].Name, records); err != nil {
		return nil, fmt.Errorf("receiving IXFR response: %w", err)
	}

	return records, nil
}

// buildIXFRRequest builds an IXFR request message
func (c *IXFRClient) buildIXFRRequest(zoneName string, currentSerial uint32, key *TSIGKey) (*protocol.Message, error) {
	name, err := protocol.ParseName(zoneName)
	if err != nil {
		return nil, err
	}

	msg := &protocol.Message{
		Header: protocol.Header{
			ID:      generateMessageID(),
			QDCount: 1,
		},
		Questions: []*protocol.Question{
			{
				Name:   name,
				QType:  protocol.TypeIXFR,
				QClass: protocol.ClassIN,
			},
		},
	}

	// Add SOA record to Authority section with current serial
	origin, err2 := protocol.ParseName(zoneName)
	if err2 != nil {
		return nil, fmt.Errorf("parsing zone name for SOA: %w", err2)
	}
	mname, merr := protocol.ParseName("ns1." + zoneName)
	if merr != nil {
		return nil, fmt.Errorf("parsing mname for SOA: %w", merr)
	}
	rname, rerr := protocol.ParseName("admin." + zoneName)
	if rerr != nil {
		return nil, fmt.Errorf("parsing rname for SOA: %w", rerr)
	}

	soaData := &protocol.RDataSOA{
		MName:   mname,
		RName:   rname,
		Serial:  currentSerial,
		Refresh: 3600,
		Retry:   600,
		Expire:  604800,
		Minimum: 86400,
	}

	soaRR := &protocol.ResourceRecord{
		Name:  origin,
		Type:  protocol.TypeSOA,
		Class: protocol.ClassIN,
		TTL:   86400,
		Data:  soaData,
	}

	msg.Authorities = append(msg.Authorities, soaRR)
	msg.Header.NSCount = 1

	// Add TSIG if key provided
	if key != nil {
		tsigRR, err := SignMessage(msg, key, 300)
		if err != nil {
			return nil, fmt.Errorf("signing message: %w", err)
		}
		msg.Additionals = append(msg.Additionals, tsigRR)
	}

	return msg, nil
}

// sendMessage sends a DNS message over TCP
func (c *IXFRClient) sendMessage(conn net.Conn, msg *protocol.Message) error {
	buf := make([]byte, 2+65535)
	n, err := msg.Pack(buf[2:])
	if err != nil {
		return err
	}

	buf[0] = byte(n >> 8)
	buf[1] = byte(n)
	err = util.WriteFull(conn, buf[:2+n])
	return err
}

// maxUnsignedTSIGMessages is the RFC 8945 §5.3.1 bound on consecutive
// unsigned messages in a TSIG-signed multi-message transfer.
const maxUnsignedTSIGMessages = 99

// ixfrStreamTracker follows the RFC 1995 §4 record structure of an IXFR
// response so the client knows exactly when the transfer is complete,
// independently of how the master split the records into TCP messages (F198,
// F199):
//
//	SOA(new)                              up-to-date (new not newer than client)
//	SOA(new) RRs... SOA                   AXFR-style full zone
//	SOA(new) [SOA(old) dels SOA(x) adds]... SOA(new)   incremental
type ixfrStreamTracker struct {
	clientSerial uint32
	newSerial    uint32
	blockSerial  uint32 // serial produced by the most recently closed diff block
	n            int
	incremental  bool
	inAdds       bool // incremental: currently in an additions section
	done         bool
	// upToDateCandidate records that the first record was an SOA not newer
	// than the client serial: the one wire shape that may terminate with a
	// clean end of stream after exactly one record (RFC 1995 §2/§4). Any
	// later record cancels it (the receive loop finishes on done, or errors
	// on a truncated stream per F199).
	upToDateCandidate bool
}

// feed consumes one answer RR and reports whether it completed the transfer.
func (t *ixfrStreamTracker) feed(rr *protocol.ResourceRecord) error {
	idx := t.n
	t.n++
	var soa *protocol.RDataSOA
	if rr != nil && rr.Type == protocol.TypeSOA {
		soa, _ = rr.Data.(*protocol.RDataSOA)
		if soa == nil {
			return fmt.Errorf("IXFR response contains a malformed SOA record")
		}
	}
	switch {
	case idx == 0:
		if soa == nil {
			return fmt.Errorf("IXFR response does not begin with an SOA record")
		}
		t.newSerial = soa.Serial
		// RFC 1995 §2/§4: a server with nothing newer answers with its SOA
		// alone — a stream that ENDS after this record. It must not finish
		// the transfer here: when the client's serial is AHEAD of the
		// master's, the in-repo master answers with a full AXFR-style stream
		// whose leading SOA is also not newer (round-011), and finishing at
		// idx 0 discarded that whole zone. Termination for the single-SOA
		// answer is the clean end of stream after exactly this one record,
		// detected by the receive loop.
		if !serialIsNewer(soa.Serial, t.clientSerial) {
			t.upToDateCandidate = true
		}
	case idx == 1:
		if soa == nil {
			return nil // AXFR-style full transfer
		}
		if soa.Serial == t.newSerial {
			t.done = true // AXFR-style transfer of an SOA-only zone
			return nil
		}
		if soa.Serial != t.clientSerial {
			return fmt.Errorf("IXFR first difference starts at serial %d, client requested %d", soa.Serial, t.clientSerial)
		}
		t.incremental = true // first diff block's old SOA opens deletions
		t.blockSerial = soa.Serial
	case soa == nil:
		return nil
	case !t.incremental:
		t.done = true // AXFR-style closing SOA
	case !t.inAdds:
		t.blockSerial = soa.Serial
		t.inAdds = true // diff block's new SOA opens additions
	case soa.Serial == t.newSerial:
		t.done = true // closing SOA
	default:
		if soa.Serial != t.blockSerial {
			return fmt.Errorf("IXFR difference sequence starts at serial %d after previous sequence produced %d", soa.Serial, t.blockSerial)
		}
		t.inAdds = false // next diff block's old SOA
	}
	return nil
}

// receiveIXFRResponse receives IXFR response records over TCP. clientSerial is
// the serial sent in the request; it distinguishes the single-SOA up-to-date
// answer from the opening SOA of a transfer.
func (c *IXFRClient) receiveIXFRResponse(conn net.Conn, expectedTXID uint16, key *TSIGKey, clientSerial uint32) ([]*protocol.ResourceRecord, error) {
	return c.receiveIXFRResponseForRequest(conn, expectedTXID, key, clientSerial, nil)
}

// receiveIXFRResponseForRequest is receiveIXFRResponse for a request whose
// TSIG MAC is requestMAC: with a key, the stream is verified as one
// RFC 8945 §5.3.1 TSIG chain starting from it (F314).
func (c *IXFRClient) receiveIXFRResponseForRequest(conn net.Conn, expectedTXID uint16, key *TSIGKey, clientSerial uint32, requestMAC []byte) ([]*protocol.ResourceRecord, error) {
	var records []*protocol.ResourceRecord
	var totalBytes int
	tracker := &ixfrStreamTracker{clientSerial: clientSerial}
	tsigChain := newTSIGStreamVerifier(key, requestMAC)
	firstMessage := true
	unsigned := 0

	for {
		if err := conn.SetReadDeadline(time.Now().Add(c.timeout)); err != nil {
			// The single-SOA up-to-date answer terminates at the end of the
			// stream, and a master that closes right after writing it can
			// surface that close at either read site: net.Pipe fails the next
			// SetReadDeadline itself ("closed pipe") instead of returning EOF
			// from the following Read. One fully received up-to-date-candidate
			// record is the complete answer.
			if tracker.n == 1 && tracker.upToDateCandidate {
				return records, nil
			}
			return nil, fmt.Errorf("setting read deadline: %w", err)
		}

		lengthBuf := make([]byte, 2)
		if _, err := io.ReadFull(conn, lengthBuf); err != nil {
			// F199: a stream that ends before its closing SOA is truncated,
			// never a complete transfer — with one exception: the up-to-date
			// answer (RFC 1995 §2) is a single SOA and the master closes the
			// stream after writing it. A clean end of stream after exactly
			// that record is the complete answer, not truncation.
			if tracker.n == 1 && tracker.upToDateCandidate {
				return records, nil
			}
			return nil, fmt.Errorf("reading message length: %w", err)
		}

		msgLen := int(lengthBuf[0])<<8 | int(lengthBuf[1])
		if msgLen == 0 || msgLen > 65535 {
			return nil, fmt.Errorf("invalid message length: %d", msgLen)
		}

		totalBytes += msgLen
		if totalBytes > maxTransferBytes {
			return nil, fmt.Errorf("IXFR response exceeds aggregate byte cap (%d bytes received)", totalBytes)
		}

		msgBuf := make([]byte, msgLen)
		if _, err := io.ReadFull(conn, msgBuf); err != nil {
			return nil, fmt.Errorf("reading message: %w", err)
		}

		// The message is intentionally NOT released: its records are
		// appended to the returned slice below, and Release() would zero
		// them (Type/TTL reset, Name/RData nil'd) before the caller reads
		// them. Unreleased pooled messages are reclaimed by the garbage
		// collector — the documented safe fallback in the protocol pool
		// contract.
		msg, err := protocol.UnpackTransferMessage(msgBuf)
		if err != nil {
			return nil, fmt.Errorf("unpacking IXFR message: %w", err)
		}

		// Verify the response transaction ID matches the request.
		// This prevents a hostile or misbehaving master from injecting
		// spoofed DNS messages into the TCP stream (CWE-290 / CWE-347).
		if msg.Header.ID != expectedTXID {
			return nil, fmt.Errorf("IXFR response TXID mismatch: got %d, want %d", msg.Header.ID, expectedTXID)
		}

		if msg.Header.Flags.RCODE != protocol.RcodeSuccess {
			return nil, fmt.Errorf("IXFR failed with rcode: %d", msg.Header.Flags.RCODE)
		}

		// F197: a keyed transfer requires TSIG on the first message, on the
		// last message, and on at least every 100th message in between
		// (RFC 8945 §5.3.1).
		if key != nil {
			if hasTSIG(msg) {
				unsigned = 0
			} else {
				if firstMessage {
					return nil, fmt.Errorf("IXFR first response is missing TSIG")
				}
				unsigned++
				if unsigned > maxUnsignedTSIGMessages {
					return nil, fmt.Errorf("IXFR response has more than %d consecutive unsigned messages", maxUnsignedTSIGMessages)
				}
			}
			// F314: signed messages are verified against the request MAC /
			// previous MAC; unsigned ones are digested into the next one.
			if !hasTSIG(msg) {
				// An unsigned message of the chain is digested as received.
				msg.TSIGSignedWire = msgBuf
			}
			if err := tsigChain.verify(msg); err != nil {
				return nil, fmt.Errorf("TSIG verification failed: %w", err)
			}
		}
		firstMessage = false

		// Process answer records
		for _, rr := range msg.Answers {
			if tracker.done {
				return nil, fmt.Errorf("IXFR response has records after its final SOA")
			}
			if err := tracker.feed(rr); err != nil {
				return nil, err
			}
			records = append(records, rr)
		}

		if tracker.done {
			if key != nil && !hasTSIG(msg) {
				return nil, fmt.Errorf("IXFR final response is missing TSIG")
			}
			break
		}

		// The up-to-date answer is complete here; a master that keeps the
		// connection open would otherwise hold it until the timeout (F950).
		if c.loneSOAEnds && tracker.n == 1 && tracker.upToDateCandidate {
			if key != nil && !hasTSIG(msg) {
				return nil, fmt.Errorf("IXFR final response is missing TSIG")
			}
			break
		}

		// Safety check
		if len(records) > maxTransferRecords {
			return nil, fmt.Errorf("IXFR response has more than %d records", maxTransferRecords)
		}
	}

	return records, nil
}

// ParseIXFRResponse parses an IXFR response and extracts changes
func (c *IXFRClient) ParseIXFRResponse(records []*protocol.ResourceRecord) (*IXFRResponse, error) {
	if len(records) == 0 {
		return nil, fmt.Errorf("empty response")
	}

	resp := &IXFRResponse{
		Records: records,
	}

	// Check if this is a single SOA (no changes)
	if len(records) == 1 && records[0].Type == protocol.TypeSOA {
		if soa, ok := records[0].Data.(*protocol.RDataSOA); ok {
			resp.NewSerial = soa.Serial
			resp.OldSerial = soa.Serial
			return resp, nil
		}
	}

	// Check if this looks like AXFR (SOA at start and end, rest in between)
	// vs IXFR (multiple SOA records interleaved with changes)
	if len(records) >= 2 {
		firstSOA, firstOK := records[0].Data.(*protocol.RDataSOA)
		lastSOA, lastOK := records[len(records)-1].Data.(*protocol.RDataSOA)

		if firstOK && lastOK && firstSOA.Serial == lastSOA.Serial {
			// Count SOA records - AXFR has exactly 2, IXFR has more
			soaCount := 0
			for _, rr := range records {
				if _, ok := rr.Data.(*protocol.RDataSOA); ok {
					soaCount++
				}
			}
			if soaCount == 2 {
				// AXFR: SOA + data records + SOA
				resp.IsAXFR = true
				resp.NewSerial = firstSOA.Serial
				return resp, nil
			}
			// IXFR format: SOA + SOA(old) + changes + SOA(new) + changes + SOA
			resp.NewSerial = firstSOA.Serial
			if oldSOA, ok := records[1].Data.(*protocol.RDataSOA); ok {
				resp.OldSerial = oldSOA.Serial
			}
			return resp, nil
		}
	}

	// Extract serials from IXFR format
	// Format: SOA(server) + [SOA(prev) + deletions + SOA(new) + additions]... + SOA(server)
	if len(records) >= 3 {
		var firstSOASerial uint32
		if firstSOA, ok := records[0].Data.(*protocol.RDataSOA); ok {
			firstSOASerial = firstSOA.Serial
			resp.NewSerial = firstSOA.Serial
		}
		if lastSOA, ok := records[len(records)-1].Data.(*protocol.RDataSOA); ok {
			if lastSOA.Serial != firstSOASerial {
				resp.IsAXFR = true
			}
		}
	}

	return resp, nil
}
