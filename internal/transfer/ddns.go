package transfer

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"

	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/zone"
)

// UpdateOperation represents a single update operation
type UpdateOperation struct {
	Name      string
	Type      uint16
	TTL       uint32
	RData     string
	Operation UpdateOpType
}

// UpdateOpType represents the type of update operation
type UpdateOpType int

const (
	// UpdateOpAdd adds a new record
	UpdateOpAdd UpdateOpType = iota
	// UpdateOpDelete deletes records (by name/type or name/type/RData)
	UpdateOpDelete
	// UpdateOpDeleteRRSet deletes all records of a specific type
	UpdateOpDeleteRRSet
	// UpdateOpDeleteName deletes all records at a name
	UpdateOpDeleteName
)

// UpdatePrerequisite represents a prerequisite condition
type UpdatePrerequisite struct {
	Name      string
	Type      uint16
	Class     uint16 // ClassANY or ClassNONE for special checks
	RData     string
	Condition PreconditionType
}

// PreconditionType represents the type of precondition check
type PreconditionType int

const (
	// PrecondExists checks if an RRset exists (value independent)
	PrecondExists PreconditionType = iota
	// PrecondExistsValue checks if an RR exists (value dependent)
	PrecondExistsValue
	// PrecondNotExists checks if an RRset does not exist
	PrecondNotExists
	// PrecondNameInUse checks if a name is in use
	PrecondNameInUse
	// PrecondNameNotInUse checks if a name is not in use
	PrecondNameNotInUse
)

// UpdateRequest represents a Dynamic DNS update request
type UpdateRequest struct {
	ZoneName      string
	ClientIP      net.IP
	Prerequisites []UpdatePrerequisite
	Updates       []UpdateOperation
	TSIGKeyName   string

	// OldSerial and NewSerial are the zone's SOA serial before and after
	// the update was applied. HandleUpdate fills them in so channel
	// consumers can journal the change without re-applying the update.
	OldSerial uint32
	NewSerial uint32

	// Diff is the record-level change ApplyUpdate actually made (SOA
	// excluded), or nil when the update was not applied through ApplyUpdate.
	// The operations above are not the change: an RRset or name delete
	// carries no RDATA, and adds that RFC 2136 rules ignore (CNAME conflicts,
	// duplicates) changed nothing, so an IXFR journal built from them
	// misses deletions and invents additions.
	Diff *UpdateDiff
}

// UpdateDiff is the net record change of one applied UPDATE.
type UpdateDiff struct {
	Removed []zone.Record
	Added   []zone.Record
}

// UpdateResponse represents the result of an update request
type UpdateResponse struct {
	Success bool
	RCode   uint8
	Message string
}

// DynamicDNSHandler handles Dynamic DNS UPDATE requests
// RFC 2136 - Dynamic Updates in the Domain Name System
type DynamicDNSHandler struct {
	zones    map[string]*zone.Zone
	zonesMu  *sync.RWMutex
	keyStore *KeyStore
	acl      map[string][]*net.IPNet // zone -> allowed networks
	aclMu    sync.RWMutex
	// updateGrants maps a TSIG key name to the zones it may update (F452).
	// A verified key with no grant for the zone is REFUSED: update rights
	// are never implied by holding a key. Guarded by aclMu.
	updateGrants map[string]map[string]bool
	updateChan   chan *UpdateRequest
	// closeMu ensures Close runs once; the closed signal IS the channel
	// being closed (range/recv stops). No separate bool needed.
	closeMu sync.Once
	// consumers counts the UpdateEvents consumers Close waits for (F665).
	// lifeMu guards closed: an update holds it (read) from the closed
	// check through its event send, Close takes it to close the channel,
	// so no update is applied without its event or sends after Close (F666).
	lifeMu    sync.RWMutex
	consumers sync.WaitGroup
	closed    bool
	// hasConsumer: an UpdateEvents consumer drains the channel, so a full
	// buffer applies backpressure instead of dropping the event (F667).
	hasConsumer bool
}

// NewDynamicDNSHandler creates a new Dynamic DNS handler
func NewDynamicDNSHandler(zones map[string]*zone.Zone) *DynamicDNSHandler {
	return &DynamicDNSHandler{
		zones:        zones,
		zonesMu:      &sync.RWMutex{},
		keyStore:     NewKeyStore(),
		acl:          make(map[string][]*net.IPNet),
		updateGrants: make(map[string]map[string]bool),
		updateChan:   make(chan *UpdateRequest, 100),
	}
}

// ddnsCanonicalName lower-cases name and makes it absolute, the form zone
// map keys and TSIG key names take on the wire.
func ddnsCanonicalName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	return name
}

// AllowKeyUpdate grants the TSIG key keyName the right to update zoneName
// (exact zone origin). Without a grant, an UPDATE signed with a valid key is
// REFUSED (F452).
func (h *DynamicDNSHandler) AllowKeyUpdate(keyName, zoneName string) {
	keyName, zoneName = ddnsCanonicalName(keyName), ddnsCanonicalName(zoneName)
	h.aclMu.Lock()
	defer h.aclMu.Unlock()
	if h.updateGrants == nil {
		h.updateGrants = make(map[string]map[string]bool)
	}
	if h.updateGrants[keyName] == nil {
		h.updateGrants[keyName] = make(map[string]bool)
	}
	h.updateGrants[keyName][zoneName] = true
}

// KeyMayUpdate reports whether keyName was granted update rights to zoneName.
func (h *DynamicDNSHandler) KeyMayUpdate(keyName, zoneName string) bool {
	h.aclMu.RLock()
	defer h.aclMu.RUnlock()
	return h.updateGrants[ddnsCanonicalName(keyName)][ddnsCanonicalName(zoneName)]
}

// UpdateCommitFunc applies an authorized, parsed UPDATE to z in place of the
// local ApplyUpdate — e.g. by replicating it through cluster consensus. It
// must return ErrPrereqFailed / ErrNotZone / ErrUpdateRefused (wrapped is
// fine) for those outcomes; any other error is answered SERVFAIL.
type UpdateCommitFunc func(z *zone.Zone, req *UpdateRequest) error

// ErrUpdateRefused is returned by an UpdateCommitFunc that declines an
// otherwise authorized update (answered REFUSED).
var ErrUpdateRefused = errors.New("ddns: update refused")

// SetZonesMu sets an external mutex to protect the zones map.
// Use this when multiple components share the same zones map.
func (h *DynamicDNSHandler) SetZonesMu(mu *sync.RWMutex) {
	h.zonesMu = mu
}

// Close shuts down the handler, closing the update channel, and waits until
// every UpdateEvents consumer has drained it: the post-apply side effects of
// accepted updates (journal, persistence) must finish before shutdown
// returns, or an acknowledged update is lost (F665).
func (h *DynamicDNSHandler) Close() {
	h.closeMu.Do(func() {
		h.lifeMu.Lock()
		h.closed = true
		close(h.updateChan)
		h.lifeMu.Unlock()
	})
	h.consumers.Wait()
}

// SetKeyStore sets the TSIG key store for authentication
func (h *DynamicDNSHandler) SetKeyStore(ks *KeyStore) {
	h.keyStore = ks
}

// AddACL adds an allowed network for a zone
func (h *DynamicDNSHandler) AddACL(zoneName string, network *net.IPNet) {
	if network == nil {
		return
	}
	zoneName = strings.ToLower(zoneName)
	// IPNet contains two mutable byte slices. Retain a private copy so a
	// caller reusing its parser/configuration buffers cannot widen the live
	// update ACL after it has been installed.
	owned := &net.IPNet{
		IP:   append(net.IP(nil), network.IP...),
		Mask: append(net.IPMask(nil), network.Mask...),
	}
	h.aclMu.Lock()
	h.acl[zoneName] = append(h.acl[zoneName], owned)
	h.aclMu.Unlock()
}

// IsAllowed checks if a client IP is allowed to update a zone
func (h *DynamicDNSHandler) IsAllowed(zoneName string, clientIP net.IP) bool {
	zoneName = strings.ToLower(zoneName)
	h.aclMu.RLock()
	networks, ok := h.acl[zoneName]
	h.aclMu.RUnlock()
	if !ok || len(networks) == 0 {
		// No ACL means allow all (but TSIG still required)
		return true
	}

	for _, network := range networks {
		if network.Contains(clientIP) {
			return true
		}
	}
	return false
}

// GetUpdateChannel returns the channel that receives update events
func (h *DynamicDNSHandler) GetUpdateChannel() <-chan *UpdateRequest {
	return h.updateChan
}

// UpdateEvents returns the update channel and registers the caller as a
// consumer that Close waits for; the caller must call done once it has
// drained the channel (F665).
func (h *DynamicDNSHandler) UpdateEvents() (events <-chan *UpdateRequest, done func()) {
	h.lifeMu.Lock()
	defer h.lifeMu.Unlock()
	if h.closed {
		return h.updateChan, func() {}
	}
	h.consumers.Add(1)
	h.hasConsumer = true
	return h.updateChan, h.consumers.Done
}

// HandleUpdate processes a Dynamic DNS UPDATE request and applies an
// accepted update to the local zone. The response is not TSIG-signed; use
// HandleUpdateRequest to sign it.
func (h *DynamicDNSHandler) HandleUpdate(req *protocol.Message, clientIP net.IP) (*protocol.Message, error) {
	resp, _, err := h.HandleUpdateRequest(req, clientIP, nil)
	return resp, err
}

// HandleUpdateRequest processes a Dynamic DNS UPDATE request. An UPDATE is
// accepted only when it is TSIG-signed with a key in the key store that the
// client address may use (the key's AllowedCIDRs) and that was granted the
// zone with AllowKeyUpdate (F452). key is the verified request key, or nil
// when the request was not authenticated; the caller must TSIG-sign the
// response with it (RFC 8945 §5.3). commit, when non-nil, applies the
// update instead of the local ApplyUpdate, and the post-apply update event
// is then not sent (the commit path owns the side effects).
func (h *DynamicDNSHandler) HandleUpdateRequest(req *protocol.Message, clientIP net.IP, commit UpdateCommitFunc) (resp *protocol.Message, key *TSIGKey, err error) {
	if req == nil {
		return nil, nil, fmt.Errorf("nil UPDATE request")
	}
	resp, key, err = h.handleUpdate(req, clientIP, commit)
	if err != nil {
		return nil, nil, err
	}
	return resp, key, nil
}

func (h *DynamicDNSHandler) handleUpdate(req *protocol.Message, clientIP net.IP, commit UpdateCommitFunc) (*protocol.Message, *TSIGKey, error) {
	// Verify this is an UPDATE request
	if req.Header.Flags.Opcode != protocol.OpcodeUpdate {
		return nil, nil, fmt.Errorf("not an UPDATE request")
	}

	// Must have exactly one zone section
	if len(req.Questions) != 1 || req.Questions[0] == nil || req.Questions[0].Name == nil {
		return h.createUpdateResponse(req, protocol.RcodeFormatError), nil, nil
	}

	zoneQuestion := req.Questions[0]
	zoneName := strings.ToLower(zoneQuestion.Name.String())

	// Get the zone
	h.zonesMu.RLock()
	z, ok := h.zones[zoneName]
	h.zonesMu.RUnlock()
	if !ok {
		return h.createUpdateResponse(req, protocol.RcodeNotZone), nil, nil
	}

	// Check if client is allowed by ACL
	if !h.IsAllowed(zoneName, clientIP) {
		return h.createUpdateResponse(req, protocol.RcodeRefused), nil, nil
	}

	// TSIG is required for Dynamic DNS: unsigned updates are refused.
	if h.keyStore == nil || !hasTSIG(req) {
		return h.createUpdateResponse(req, protocol.RcodeRefused), nil, nil
	}
	keyName, err := getTSIGKeyName(req)
	if err != nil {
		return h.createUpdateResponse(req, protocol.RcodeFormatError), nil, nil
	}
	key, ok := h.keyStore.GetKey(keyName)
	if !ok {
		return h.createUpdateResponse(req, protocol.RcodeNotAuth), nil, nil
	}
	if err := h.keyStore.ValidateKeySource(keyName, clientIP); err != nil {
		return h.createUpdateResponse(req, protocol.RcodeNotAuth), nil, nil
	}
	if err := VerifyMessage(req, key, nil); err != nil {
		return h.createUpdateResponse(req, protocol.RcodeNotAuth), nil, nil
	}
	// From here on the request is authenticated with key, so every
	// response is signed with it by the caller.

	// F452: the key must have been granted update rights to this zone.
	if !h.KeyMayUpdate(keyName, zoneName) {
		return h.createUpdateResponse(req, protocol.RcodeRefused), key, nil
	}

	if !updateRRsWellFormed(req.Answers, req.Authorities) {
		return h.createUpdateResponse(req, protocol.RcodeFormatError), key, nil
	}

	// Parse the wire RRs into typed update + prerequisite structs.
	// Prerequisite *checking* happens later, inside ApplyUpdate, under
	// z.Lock() — see M-6. The earlier unlocked check at this site
	// raced concurrent updates AND read z.Records without z.RLock().
	updates, err := h.parseUpdates(req.Authorities)
	if err != nil {
		return h.createUpdateResponse(req, protocol.RcodeFormatError), key, nil
	}

	updateReq := &UpdateRequest{
		ZoneName:      zoneName,
		ClientIP:      clientIP,
		Prerequisites: h.parsePrerequisites(req.Answers),
		Updates:       updates,
		TSIGKeyName:   keyName,
	}
	if err := validateUpdateWithinZone(z, updateReq); err != nil {
		return h.createUpdateResponse(req, protocol.RcodeNotZone), key, nil
	}

	if commit != nil {
		// The commit path (e.g. Raft) applies the update and owns its
		// side effects; it must not hold zonesMu, which its apply path
		// may need.
		if err := commit(z, updateReq); err != nil {
			return h.createUpdateResponse(req, updateErrorRcode(err)), key, nil
		}
		return h.createUpdateResponse(req, protocol.RcodeSuccess), key, nil
	}

	// SECURITY (V-06 fix + M-6): Apply update synchronously to prevent
	// TOCTOU race. ApplyUpdate now also re-checks prerequisites under
	// the same z.Lock() that gates the mutating operations, so two
	// concurrent UPDATEs with mutually-exclusive prereqs can't both
	// pass. Prereq failures return ErrPrereqFailed → the prerequisite's RCODE;
	// any other error → ServFail.
	h.lifeMu.RLock()
	defer h.lifeMu.RUnlock()
	if h.closed {
		// Shutting down: an update applied now would never reach the
		// journal or disk (F666).
		return h.createUpdateResponse(req, protocol.RcodeServerFailure), key, nil
	}
	h.zonesMu.Lock()
	z.RLock()
	if z.SOA != nil {
		updateReq.OldSerial = z.SOA.Serial
	}
	z.RUnlock()
	err = ApplyUpdate(z, updateReq)
	if err == nil {
		z.RLock()
		if z.SOA != nil {
			updateReq.NewSerial = z.SOA.Serial
		}
		z.RUnlock()
	}
	h.zonesMu.Unlock()
	if err != nil {
		return h.createUpdateResponse(req, updateErrorRcode(err)), key, nil
	}

	// Notify update channel for post-apply side effects (IXFR journal,
	// audit, persistence). The update is ALREADY applied above — consumers
	// must never call ApplyUpdate again. With a registered consumer the send
	// waits for buffer space: dropping it lost the journal entry and the
	// persistence of an acknowledged update (F667). Without one it stays
	// non-blocking.
	if h.hasConsumer {
		h.updateChan <- updateReq
	} else {
		select {
		case h.updateChan <- updateReq:
		default:
		}
	}

	// Return success response
	return h.createUpdateResponse(req, protocol.RcodeSuccess), key, nil
}

// updateRRsWellFormed checks the RR formats RFC 2136 §3.2.3 and §3.4.1.2 make
// FORMERR. Every prerequisite and update RR is of the zone's class (IN) or ANY
// or NONE (anything else would otherwise be stored as an IN record). A
// prerequisite RR of any class carries TTL 0, and an ANY or NONE prerequisite
// carries no RDATA. An ANY or NONE update RR carries TTL 0, and an ANY one no
// RDATA (a NONE update RR names the RR to delete, so it has RDATA). No update RR
// is a transfer or mail meta-type (IXFR, AXFR, MAILB, MAILA), and TYPE ANY
// appears only with class ANY (delete all RRsets at a name).
func updateRRsWellFormed(prereqs, updates []*protocol.ResourceRecord) bool {
	hasRData := func(rr *protocol.ResourceRecord) bool { return rr.Data != nil && rr.Data.Len() > 0 }
	check := func(rr *protocol.ResourceRecord, prerequisite bool) bool {
		if rr == nil || rr.Name == nil {
			return false
		}
		if prerequisite && rr.TTL != 0 {
			return false
		}
		if !prerequisite {
			switch rr.Type {
			case protocol.TypeIXFR, protocol.TypeAXFR, protocol.TypeMAILB, protocol.TypeMAILA:
				return false
			case protocol.TypeANY:
				// Only "delete all RRsets at a name" (class ANY) uses TYPE ANY.
				if rr.Class != protocol.ClassANY {
					return false
				}
			}
		}
		switch rr.Class {
		case protocol.ClassIN:
			return true
		case protocol.ClassANY:
			return rr.TTL == 0 && !hasRData(rr)
		case protocol.ClassNONE:
			return rr.TTL == 0 && !(prerequisite && hasRData(rr))
		}
		return false
	}
	for _, rr := range prereqs {
		if !check(rr, true) {
			return false
		}
	}
	for _, rr := range updates {
		if !check(rr, false) {
			return false
		}
	}
	return true
}

// updateErrorRcode maps an apply/commit error to the UPDATE RCODE.
func updateErrorRcode(err error) uint8 {
	switch {
	// RFC 2136 §2.4: each failed prerequisite has its own RCODE (F766).
	case errors.Is(err, errPrereqNameMissing):
		return protocol.RcodeNameError
	case errors.Is(err, errPrereqNameExists):
		return protocol.RcodeYXDomain
	case errors.Is(err, errPrereqRRsetExists):
		return protocol.RcodeYXRRSet
	case errors.Is(err, ErrPrereqFailed):
		return protocol.RcodeNXRRSet
	case errors.Is(err, ErrNotZone):
		return protocol.RcodeNotZone
	case errors.Is(err, ErrUpdateRefused):
		return protocol.RcodeRefused
	default:
		return protocol.RcodeServerFailure
	}
}

// PlanUpdate evaluates update against a private copy of z with the exact
// RFC 2136 semantics of ApplyUpdate (prerequisites, apex SOA/NS protection,
// CNAME and duplicate rules) and returns the resulting record-level change:
// the records to remove and the records to add, SOA excluded (the SOA serial
// is maintained by whoever applies the change). z itself is not modified.
// soaChanged reports that the update carries an SOA add (RFC 2136 §3.4.2.2
// SOA replacement), which has no record-level equivalent. Used to
// replicate an UPDATE through cluster consensus as primitive record writes.
func PlanUpdate(z *zone.Zone, update *UpdateRequest) (removed, added []zone.Record, soaChanged bool, err error) {
	if z == nil {
		return nil, nil, false, fmt.Errorf("ddns: nil zone")
	}
	if update == nil {
		return nil, nil, false, fmt.Errorf("ddns: nil update request")
	}
	z.RLock()
	shadow := zone.NewZone(z.Origin)
	shadow.Origin = z.Origin
	shadow.DefaultTTL = z.DefaultTTL
	if z.SOA != nil {
		soa := *z.SOA
		shadow.SOA = &soa
	}
	for name, recs := range z.Records {
		shadow.Records[name] = append([]zone.Record(nil), recs...)
	}
	before := make(map[string][]zone.Record, len(z.Records))
	for name, recs := range z.Records {
		before[name] = append([]zone.Record(nil), recs...)
	}
	z.RUnlock()

	if err := ApplyUpdate(shadow, update); err != nil {
		return nil, nil, false, err
	}

	recKey := func(r zone.Record) string {
		class := strings.ToUpper(r.Class)
		if class == "" {
			class = "IN"
		}
		return fmt.Sprintf("%s\x00%s\x00%s\x00%d\x00%s", strings.ToLower(r.Name), strings.ToUpper(r.Type), class, r.TTL, r.RData)
	}
	count := func(recs map[string][]zone.Record) map[string]int {
		m := make(map[string]int)
		for _, rs := range recs {
			for _, r := range rs {
				if !strings.EqualFold(r.Type, "SOA") {
					m[recKey(r)]++
				}
			}
		}
		return m
	}
	oldCount, newCount := count(before), count(shadow.Records)
	diff := func(from map[string][]zone.Record, other map[string]int) []zone.Record {
		var out []zone.Record
		names := make([]string, 0, len(from))
		for name := range from {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			for _, r := range from[name] {
				if strings.EqualFold(r.Type, "SOA") {
					continue
				}
				k := recKey(r)
				if other[k] > 0 {
					other[k]--
					continue
				}
				out = append(out, r)
			}
		}
		return out
	}
	removed = diff(before, newCount)
	added = diff(shadow.Records, oldCount)

	for _, op := range update.Updates {
		if op.Operation == UpdateOpAdd && op.Type == protocol.TypeSOA {
			soaChanged = true
		}
	}
	return removed, added, soaChanged, nil
}

// checkPrerequisites verifies all prerequisites are met
func (h *DynamicDNSHandler) checkPrerequisites(z *zone.Zone, prereqs []*protocol.ResourceRecord) error {
	for _, rr := range prereqs {
		name := strings.ToLower(rr.Name.String())

		switch rr.Class {
		case protocol.ClassANY:
			// YXDOMAIN or YXRRSET - name or RRset must exist
			if rr.Type == protocol.TypeANY {
				// YXDOMAIN - any records at name
				if !zoneNameExists(z, name) {
					return fmt.Errorf("name does not exist: %s", name)
				}
			} else {
				// YXRRSET - specific type must exist
				if !zoneTypeExists(z, name, rr.Type) {
					return fmt.Errorf("RRset does not exist: %s %d", name, rr.Type)
				}
			}
		case protocol.ClassNONE:
			// NXDOMAIN or NXRRSET - name or RRset must not exist
			if rr.Type == protocol.TypeANY {
				// NXDOMAIN - no records at name
				if zoneNameExists(z, name) {
					return fmt.Errorf("name exists: %s", name)
				}
			} else {
				// NXRRSET - specific type must not exist
				if zoneTypeExists(z, name, rr.Type) {
					return fmt.Errorf("RRset exists: %s %d", name, rr.Type)
				}
			}
		default:
			// Value-dependent prerequisite (RR must exist with this value)
			if !zoneRecordExists(z, name, rr.Type, rr.Data.String()) {
				return fmt.Errorf("record does not exist: %s %d", name, rr.Type)
			}
		}
	}
	return nil
}

// parsePrerequisites extracts prerequisites from resource records
func (h *DynamicDNSHandler) parsePrerequisites(prereqs []*protocol.ResourceRecord) []UpdatePrerequisite {
	var result []UpdatePrerequisite
	for _, rr := range prereqs {
		name := strings.ToLower(rr.Name.String())

		var condition PreconditionType
		var rdata string
		switch rr.Class {
		case protocol.ClassANY:
			if rr.Type == protocol.TypeANY {
				condition = PrecondNameInUse
			} else {
				condition = PrecondExists
			}
		case protocol.ClassNONE:
			if rr.Type == protocol.TypeANY {
				condition = PrecondNameNotInUse
			} else {
				condition = PrecondNotExists
			}
		default:
			condition = PrecondExistsValue
			if rr.Data != nil {
				rdata = rr.Data.String()
			}
		}

		result = append(result, UpdatePrerequisite{
			Name:      name,
			Type:      rr.Type,
			Class:     rr.Class,
			RData:     rdata,
			Condition: condition,
		})
	}
	return result
}

// parseUpdates extracts update operations from resource records
func (h *DynamicDNSHandler) parseUpdates(updates []*protocol.ResourceRecord) ([]UpdateOperation, error) {
	var result []UpdateOperation
	for _, rr := range updates {
		name := strings.ToLower(rr.Name.String())

		var op UpdateOpType
		var rdata string

		// Determine operation based on Class and TTL
		switch rr.Class {
		case protocol.ClassANY:
			// Delete all RRsets at a name or one RRset (RFC 2136 §2.5.2, §2.5.3)
			if rr.Type == protocol.TypeANY {
				op = UpdateOpDeleteName
			} else {
				op = UpdateOpDeleteRRSet
			}
		case protocol.ClassNONE:
			// Delete a specific RR (RFC 2136 §2.5.4)
			op = UpdateOpDelete
			if rr.Data != nil {
				rdata = rr.Data.String()
			}
		default:
			// Addition
			op = UpdateOpAdd
			rdata = rr.Data.String()
		}

		result = append(result, UpdateOperation{
			Name:      name,
			Type:      rr.Type,
			TTL:       rr.TTL,
			RData:     rdata,
			Operation: op,
		})
	}
	return result, nil
}

// createUpdateResponse creates an UPDATE response message
func (h *DynamicDNSHandler) createUpdateResponse(req *protocol.Message, rcode uint8) *protocol.Message {
	if req == nil {
		resp := &protocol.Message{}
		resp.Header.Flags = protocol.NewResponseFlags(rcode)
		return resp
	}
	return &protocol.Message{
		Header: protocol.Header{
			ID:      req.Header.ID,
			QDCount: req.Header.QDCount,
			Flags:   protocol.NewResponseFlags(rcode),
		},
		Questions: req.Questions,
	}
}

// IsUpdateRequest checks if a message is a Dynamic DNS UPDATE request
func IsUpdateRequest(msg *protocol.Message) bool {
	if msg == nil {
		return false
	}
	return msg.Header.Flags.Opcode == protocol.OpcodeUpdate && !msg.Header.Flags.QR
}

// IsUpdateResponse checks if a message is an UPDATE response
func IsUpdateResponse(msg *protocol.Message) bool {
	if msg == nil {
		return false
	}
	return msg.Header.Flags.Opcode == protocol.OpcodeUpdate && msg.Header.Flags.QR
}

// ErrPrereqFailed is returned by ApplyUpdate when an RFC 2136
// prerequisite does not hold against the current zone state. The
// handler maps it to the appropriate NXRRSet/YXRRSet/NXDomain/
// YXDomain RCODE rather than the generic ServFail it returns for
// other errors.
var ErrPrereqFailed = errors.New("ddns: prerequisite failed")

// The failures an ErrPrereqFailed refines: a name that must be in use is not
// (NXDOMAIN), a name that must be unused is in use (YXDOMAIN), an RRset that
// must not exist does (YXRRSET). Any other failed prerequisite is NXRRSET.
var (
	errPrereqNameMissing = errors.New("name not in use")
	errPrereqNameExists  = errors.New("name in use")
	errPrereqRRsetExists = errors.New("RRset exists")
)

// ErrNotZone is returned when an UPDATE prerequisite or operation owner is
// outside the target zone. RFC 2136 requires the handler to answer NOTZONE.
var ErrNotZone = errors.New("ddns: name outside zone")

// ApplyUpdate applies an update to a zone. The prerequisite check and
// the mutating operations run under a single z.Lock() acquisition so
// concurrent UPDATEs with mutually-exclusive prerequisites can't both
// pass — fixing the TOCTOU window the handler used to leave open by
// doing an extra unlocked prereq check before calling here (M-6).
func ApplyUpdate(z *zone.Zone, update *UpdateRequest) error {
	if z == nil {
		return fmt.Errorf("ddns: nil zone")
	}
	if update == nil {
		return fmt.Errorf("ddns: nil update request")
	}

	z.Lock()
	defer z.Unlock()

	if err := validateUpdateWithinZone(z, update); err != nil {
		return err
	}

	// Check prerequisites under the same lock that protects the apply
	// loop below. Any failure here is reported as ErrPrereqFailed so
	// the handler can return the RFC 2136 prereq RCODE; bare error
	// wrapping is fine because errors.Is unwraps fmt.Errorf chains.
	for _, precond := range update.Prerequisites {
		if err := checkPrerequisiteOnZone(z, precond); err != nil {
			return fmt.Errorf("%w: %w", ErrPrereqFailed, err)
		}
	}
	if err := checkValuePrereqRRsetsExact(z, update.Prerequisites); err != nil {
		return fmt.Errorf("%w: %w", ErrPrereqFailed, err)
	}

	// RFC 2136 §3.4.2 requires the update to be atomic: all operations
	// apply or none do. Validate every add up front so a mid-sequence
	// failure (malformed RDATA) cannot leave prior operations applied
	// while the serial bump is skipped — the zone would hold an
	// unjournaled in-memory-only change that vanishes on restart and
	// stays invisible to secondaries. Delete operations cannot fail
	// here, so adds are the only pre-pass needed.
	apex := normalizeZoneOwner(z.Origin, z.Origin)
	for _, op := range update.Updates {
		if op.Operation == UpdateOpAdd {
			owner := normalizeZoneOwner(op.Name, z.Origin)
			if err := zone.ValidateRecordData(owner, op.RData); err != nil {
				return err
			}
			// Data whose text form does not read back (a CNAME to a name
			// with a character that text names cannot hold) would never be
			// served, and the zone file with it would keep the server from
			// starting. The SOA is checked below.
			if typeName := protocol.TypeString(op.Type); op.Type != protocol.TypeSOA && protocol.ParseRDataText(typeName, op.RData) == nil {
				return fmt.Errorf("ddns: unsupported %s data for %s", typeName, owner)
			}
			// applyAddToZone rejects an apex SOA it cannot parse. A wire SOA
			// whose names carry characters the text form cannot round-trip
			// (a space in a label) reaches that point after earlier
			// operations were applied, so check it here.
			if op.Type == protocol.TypeSOA && owner == apex && zone.ParseSOAFromRData(op.RData) == nil {
				return fmt.Errorf("ddns: malformed SOA rdata")
			}
		}
	}

	// Remember the owners the operations touch, to report the net change.
	touched := make(map[string][]zone.Record)
	for _, op := range update.Updates {
		name := normalizeZoneOwner(op.Name, z.Origin)
		if _, seen := touched[name]; !seen {
			touched[name] = append([]zone.Record(nil), z.Records[name]...)
		}
	}

	// Apply each update operation
	for _, op := range update.Updates {
		if err := applyOperationToZone(z, op); err != nil {
			return err
		}
	}
	update.Diff = diffTouchedOwners(z, touched)

	// Bump SOA serial after successful mutation (RFC 2136 §3.7)
	zone.IncrementSerial(z)

	return nil
}

// diffTouchedOwners returns the records that left and entered the given
// owners (before holds each owner's records prior to the update). SOA records
// are skipped: the journal carries the serial change itself. Caller holds
// z.Lock().
func diffTouchedOwners(z *zone.Zone, before map[string][]zone.Record) *UpdateDiff {
	key := func(r zone.Record) string {
		class := strings.ToUpper(r.Class)
		if class == "" {
			class = "IN"
		}
		return fmt.Sprintf("%s\x00%s\x00%d\x00%s", strings.ToUpper(r.Type), class, r.TTL, r.RData)
	}
	diff := &UpdateDiff{}
	names := make([]string, 0, len(before))
	for name := range before {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		old, cur := before[name], z.Records[name]
		oldCount := make(map[string]int, len(old))
		for _, r := range old {
			oldCount[key(r)]++
		}
		curCount := make(map[string]int, len(cur))
		for _, r := range cur {
			curCount[key(r)]++
		}
		for _, r := range old {
			if strings.EqualFold(r.Type, "SOA") {
				continue
			}
			if k := key(r); curCount[k] > 0 {
				curCount[k]--
			} else {
				diff.Removed = append(diff.Removed, r)
			}
		}
		for _, r := range cur {
			if strings.EqualFold(r.Type, "SOA") {
				continue
			}
			if k := key(r); oldCount[k] > 0 {
				oldCount[k]--
			} else {
				diff.Added = append(diff.Added, r)
			}
		}
	}
	return diff
}

func validateUpdateWithinZone(z *zone.Zone, update *UpdateRequest) error {
	if z == nil {
		return fmt.Errorf("ddns: nil zone")
	}
	if update == nil {
		return fmt.Errorf("ddns: nil update request")
	}

	for _, precond := range update.Prerequisites {
		if !nameWithinZone(precond.Name, z.Origin) {
			return fmt.Errorf("%w: %s", ErrNotZone, precond.Name)
		}
	}
	for _, op := range update.Updates {
		if !nameWithinZone(op.Name, z.Origin) {
			return fmt.Errorf("%w: %s", ErrNotZone, op.Name)
		}
	}
	return nil
}

func nameWithinZone(name, origin string) bool {
	name = strings.ToLower(name)
	origin = strings.ToLower(origin)
	if !strings.HasSuffix(origin, ".") {
		origin += "."
	}
	if !strings.HasSuffix(name, ".") {
		return true
	}
	return name == origin || strings.HasSuffix(name, "."+origin)
}

// checkPrerequisiteOnZone checks a single prerequisite
func checkPrerequisiteOnZone(z *zone.Zone, precond UpdatePrerequisite) error {
	switch precond.Condition {
	case PrecondExists:
		if !zoneTypeExists(z, precond.Name, precond.Type) {
			return fmt.Errorf("prerequisite failed: RRset does not exist")
		}
	case PrecondNotExists:
		if zoneTypeExists(z, precond.Name, precond.Type) {
			return fmt.Errorf("prerequisite failed: %w", errPrereqRRsetExists)
		}
	case PrecondNameInUse:
		if !zoneNameExists(z, precond.Name) {
			return fmt.Errorf("prerequisite failed: %w", errPrereqNameMissing)
		}
	case PrecondNameNotInUse:
		if zoneNameExists(z, precond.Name) {
			return fmt.Errorf("prerequisite failed: %w", errPrereqNameExists)
		}
	case PrecondExistsValue:
		if precond.RData != "" {
			if !zoneRecordExists(z, precond.Name, precond.Type, precond.RData) {
				return fmt.Errorf("prerequisite failed: specific RR does not exist")
			}
		} else if !zoneTypeExists(z, precond.Name, precond.Type) {
			// When RData is empty, fall back to type-existence check
			return fmt.Errorf("prerequisite failed: RRset does not exist")
		}
	}
	return nil
}

// checkValuePrereqRRsetsExact enforces RFC 2136 §3.2.3/§3.2.5 (F84):
// value-dependent prerequisite RRs are grouped into RRsets by NAME and TYPE,
// and each zone RRset must match its prerequisite RRset exactly — a zone RR
// absent from the prerequisite set fails it, not only a missing prereq RR
// (which checkPrerequisiteOnZone already rejects). Caller holds z.Lock().
func checkValuePrereqRRsetsExact(z *zone.Zone, prereqs []UpdatePrerequisite) error {
	type rrsetKey struct {
		name   string
		rrType uint16
	}
	sets := make(map[rrsetKey][]string)
	var order []rrsetKey
	for _, p := range prereqs {
		if p.Condition != PrecondExistsValue || p.RData == "" {
			continue
		}
		k := rrsetKey{normalizeZoneOwner(p.Name, z.Origin), p.Type}
		if _, seen := sets[k]; !seen {
			order = append(order, k)
		}
		sets[k] = append(sets[k], p.RData)
	}
	for _, k := range order {
		typeStr := protocol.TypeString(k.rrType)
		for _, r := range z.Records[k.name] {
			if r.Type != typeStr {
				continue
			}
			found := false
			for _, v := range sets[k] {
				if updateRDataEqual(k.rrType, r.RData, v) {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("prerequisite failed: RRset %s %s has RR %q not in prerequisite RRset", k.name, typeStr, r.RData)
			}
		}
	}
	return nil
}

// zoneApexName returns the zone origin in the lower-case absolute form used
// as the z.Records key for the apex.
func zoneApexName(z *zone.Zone) string {
	apex := strings.ToLower(strings.TrimSpace(z.Origin))
	if !strings.HasSuffix(apex, ".") {
		apex += "."
	}
	return apex
}

// applyOperationToZone applies a single update operation
func applyOperationToZone(z *zone.Zone, op UpdateOperation) error {
	// RFC 2136 §3.4.2.3/§3.4.2.4 (F82): deletes never remove the apex SOA,
	// never remove the apex NS RRset, and never remove the last apex NS.
	if op.Operation != UpdateOpAdd && normalizeZoneOwner(op.Name, z.Origin) == zoneApexName(z) {
		switch op.Operation {
		case UpdateOpDeleteName:
			zoneDeleteApexNonSOANS(z)
			return nil
		case UpdateOpDeleteRRSet:
			if op.Type == protocol.TypeSOA || op.Type == protocol.TypeNS {
				return nil
			}
		case UpdateOpDelete:
			if op.Type == protocol.TypeSOA {
				return nil
			}
			if op.Type == protocol.TypeNS && zoneTypeCount(z, zoneApexName(z), "NS") <= 1 {
				return nil
			}
		}
	}

	switch op.Operation {
	case UpdateOpAdd:
		name := normalizeZoneOwner(op.Name, z.Origin)
		if err := zone.ValidateRecordData(name, op.RData); err != nil {
			return err
		}
		return applyAddToZone(z, name, op)

	case UpdateOpDelete:
		// Delete specific record (name + type + rdata)
		zoneDeleteRecord(z, op.Name, op.Type, op.RData)

	case UpdateOpDeleteRRSet:
		// Delete all records of type at name
		zoneDeleteRRSet(z, op.Name, op.Type)

	case UpdateOpDeleteName:
		// Delete all records at name
		zoneDeleteName(z, op.Name)
	}

	return nil
}

// applyAddToZone implements the RFC 2136 §3.4.2.2 Add semantics. The
// previous implementation appended unconditionally, which duplicated
// identical RRs on replayed UPDATEs, allowed CNAME to coexist with other
// data, and stacked multiple SOA records at the apex.
//
// Rules applied (caller holds z.Lock()):
//   - Owner has a CNAME and the add is not a CNAME → silently ignored.
//   - Add is a CNAME and owner has non-CNAME data → silently ignored.
//   - Add is a CNAME over an existing CNAME → replaces it (singleton RRset).
//   - Add is an SOA: ignored unless at the apex with an RFC 1982-newer
//     serial, in which case it replaces the existing SOA.
//   - Identical name+type+rdata already present → TTL updated in place,
//     no duplicate appended.
func applyAddToZone(z *zone.Zone, name string, op UpdateOperation) error {
	typeStr := protocol.TypeString(op.Type)
	existing := z.Records[name]

	if typeStr == "CNAME" {
		for i, r := range existing {
			if r.Type == "CNAME" {
				// Singleton RRset: replace in place.
				existing[i].TTL = op.TTL
				existing[i].RData = op.RData
				return nil
			}
		}
		if len(existing) > 0 {
			return nil // non-CNAME data exists at owner: ignore
		}
	} else {
		for _, r := range existing {
			if r.Type == "CNAME" {
				return nil // owner is an alias: ignore non-CNAME adds
			}
		}
	}

	if typeStr == "SOA" {
		apex := strings.ToLower(z.Origin)
		if !strings.HasSuffix(apex, ".") {
			apex += "."
		}
		if name != apex {
			return nil // SOA outside the apex: ignore
		}
		newSOA := zone.ParseSOAFromRData(op.RData)
		if newSOA == nil {
			return fmt.Errorf("ddns: malformed SOA rdata")
		}
		if z.SOA != nil && !zone.SerialIsNewer(newSOA.Serial, z.SOA.Serial) {
			return nil // not newer (RFC 1982): ignore
		}
		newSOA.Name = name
		newSOA.TTL = op.TTL
		z.SOA = newSOA
		for i, r := range existing {
			if r.Type == "SOA" {
				existing[i].TTL = op.TTL
				existing[i].RData = op.RData
				return nil
			}
		}
		z.Records[name] = append(existing, zone.Record{
			Name: name, Type: typeStr, TTL: op.TTL, RData: op.RData,
		})
		return nil
	}

	// All RRs of an RRset share one TTL (RFC 2181 §5.2): the added RR's TTL
	// applies to the whole set, not just the new or matching member (F716).
	dup := false
	for i, r := range existing {
		if r.Type != typeStr {
			continue
		}
		existing[i].TTL = op.TTL
		if sameRDataValue(op.Type, r.RData, op.RData) {
			dup = true
		}
	}
	// Duplicate suppression: identical RDATA updates the TTL only.
	if dup {
		return nil
	}

	z.Records[name] = append(existing, zone.Record{
		Name:  name,
		Type:  typeStr,
		TTL:   op.TTL,
		RData: op.RData,
	})
	return nil
}

// Helper functions for zone operations

func normalizeZoneOwner(name, origin string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	origin = strings.ToLower(strings.TrimSpace(origin))
	if !strings.HasSuffix(name, ".") {
		name = name + "." + origin
	}
	return name
}

// zoneNameExists checks if any records exist at the given name
func zoneNameExists(z *zone.Zone, name string) bool {
	// Normalize name
	name = normalizeZoneOwner(name, z.Origin)
	records, ok := z.Records[name]
	return ok && len(records) > 0
}

// zoneTypeExists checks if any records of the given type exist at the name
func zoneTypeExists(z *zone.Zone, name string, rrType uint16) bool {
	// Normalize name
	name = normalizeZoneOwner(name, z.Origin)
	records, ok := z.Records[name]
	if !ok {
		return false
	}
	typeStr := protocol.TypeString(rrType)
	for _, r := range records {
		if r.Type == typeStr {
			return true
		}
	}
	return false
}

// updateRDataEqual compares stored and requested RDATA with the zone package's
// canonical comparison: domain names match case-insensitively, while TXT, SPF,
// CAA, URI and the other character-string payloads stay case-sensitive.
func updateRDataEqual(rrType uint16, stored, requested string) bool {
	return zone.RDataEqual(protocol.TypeString(rrType), stored, requested) ||
		sameRDataValue(rrType, stored, requested)
}

// sameRDataValue reports whether two RDATA texts parse to the same value.
// F694: stored text is the zone file's spelling ("2001:0DB8::0001"), the
// requested text is rendered from wire RDATA ("2001:db8::1").
func sameRDataValue(rrType uint16, a, b string) bool {
	if a == b {
		return true
	}
	ra := protocol.ParseRDataText(protocol.TypeString(rrType), a)
	rb := protocol.ParseRDataText(protocol.TypeString(rrType), b)
	return ra != nil && rb != nil && ra.String() == rb.String()
}

// zoneRecordExists checks if a specific record exists
func zoneRecordExists(z *zone.Zone, name string, rrType uint16, rdata string) bool {
	// Normalize name
	name = normalizeZoneOwner(name, z.Origin)
	records, ok := z.Records[name]
	if !ok {
		return false
	}
	typeStr := protocol.TypeString(rrType)
	for _, r := range records {
		if r.Type == typeStr && updateRDataEqual(rrType, r.RData, rdata) {
			return true
		}
	}
	return false
}

// zoneDeleteRecord deletes a specific record
func zoneDeleteRecord(z *zone.Zone, name string, rrType uint16, rdata string) {
	// Normalize name
	name = normalizeZoneOwner(name, z.Origin)
	records, ok := z.Records[name]
	if !ok {
		return
	}

	typeStr := protocol.TypeString(rrType)
	var newRecords []zone.Record
	for _, r := range records {
		if !(r.Type == typeStr && updateRDataEqual(rrType, r.RData, rdata)) {
			newRecords = append(newRecords, r)
		}
	}
	// Remove the map key entirely when no records remain, matching the
	// behavior of zone.Manager.DeleteRecord. Leaving an empty slice
	// behind accumulates empty-name entries that the rest of the code
	// has to defensively len()-check; they also leak into AXFR/IXFR
	// enumerations and zone export.
	if len(newRecords) == 0 {
		delete(z.Records, name)
	} else {
		z.Records[name] = newRecords
	}
}

// zoneDeleteRRSet deletes all records of a specific type at a name
func zoneDeleteRRSet(z *zone.Zone, name string, rrType uint16) {
	// Normalize name
	name = normalizeZoneOwner(name, z.Origin)
	records, ok := z.Records[name]
	if !ok {
		return
	}

	typeStr := protocol.TypeString(rrType)
	var newRecords []zone.Record
	for _, r := range records {
		if r.Type != typeStr {
			newRecords = append(newRecords, r)
		}
	}
	if len(newRecords) == 0 {
		delete(z.Records, name)
	} else {
		z.Records[name] = newRecords
	}
}

// zoneTypeCount counts records of typeStr at the normalized owner name.
func zoneTypeCount(z *zone.Zone, name, typeStr string) int {
	n := 0
	for _, r := range z.Records[name] {
		if r.Type == typeStr {
			n++
		}
	}
	return n
}

// zoneDeleteApexNonSOANS implements an ANY/ANY delete at the apex: every
// RRset except SOA and NS is removed (RFC 2136 §3.4.2.3).
func zoneDeleteApexNonSOANS(z *zone.Zone) {
	apex := zoneApexName(z)
	var kept []zone.Record
	for _, r := range z.Records[apex] {
		if r.Type == "SOA" || r.Type == "NS" {
			kept = append(kept, r)
		}
	}
	if len(kept) == 0 {
		delete(z.Records, apex)
	} else {
		z.Records[apex] = kept
	}
}

// zoneDeleteName deletes all records at a name
func zoneDeleteName(z *zone.Zone, name string) {
	// Normalize name
	name = normalizeZoneOwner(name, z.Origin)
	delete(z.Records, name)
}
