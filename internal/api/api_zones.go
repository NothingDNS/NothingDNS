package api

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/nothingdns/nothingdns/internal/cluster/raft"
	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/util"
	"github.com/nothingdns/nothingdns/internal/zone"
)

const maxBulkPTRPatternLength = 255

func (s *Server) handleZones(w http.ResponseWriter, r *http.Request) {
	if s.requireOperator(w, r) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.handleListZones(w, r)
	case http.MethodPost:
		s.handleCreateZone(w, r)
	default:
		s.writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

// handleListZones returns list of zones with serial and record count.
func (s *Server) handleListZones(w http.ResponseWriter, _ *http.Request) {
	zs := NewZoneService(s.zoneManager)
	resp := zs.ListZones()
	s.writeJSON(w, http.StatusOK, resp)
}

// handleZoneActions dispatches zone-specific operations based on path and method.
// Routes: DELETE /api/v1/zones/{name}
//
//	GET    /api/v1/zones/{name}/records
//	POST   /api/v1/zones/{name}/records
//	PUT    /api/v1/zones/{name}/records
//	DELETE /api/v1/zones/{name}/records
//	GET    /api/v1/zones/{name}/soa
//	PUT    /api/v1/zones/{name}/soa
//	GET    /api/v1/zones/{name}/export
//
// SECURITY: All authenticated operators have global access to all zones.
// There is no per-zone or multi-tenant isolation. This is by design.
func (s *Server) handleZoneActions(w http.ResponseWriter, r *http.Request) {
	if s.requireOperator(w, r) {
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/zones/")

	// Decode URL-encoded zone name (e.g., "example.com." from "example.com.")
	zoneName, err := url.PathUnescape(path)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "Invalid zone name")
		return
	}

	if s.zoneManager == nil {
		s.writeError(w, http.StatusServiceUnavailable, "Zone manager not available")
		return
	}

	// Check if there's a sub-path after the zone name
	parts := strings.SplitN(zoneName, "/", 2)
	// Any spelling of the name addresses the zone, on every endpoint (F1014).
	if parts[0] != "" {
		parts[0] = strings.ToLower(strings.TrimSuffix(parts[0], ".")) + "."
	}
	if len(parts) == 1 || parts[1] == "" {
		// /api/v1/zones/{name}
		switch r.Method {
		case http.MethodGet:
			s.handleGetZone(w, r, parts[0])
		case http.MethodDelete:
			s.handleDeleteZone(w, r, parts[0])
		default:
			s.writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
		return
	}

	zoneName = parts[0]
	subPath := parts[1]

	switch subPath {
	case "records":
		switch r.Method {
		case http.MethodGet:
			s.handleGetRecords(w, r, zoneName)
		case http.MethodPost:
			s.handleAddRecord(w, r, zoneName)
		case http.MethodPut:
			s.handleUpdateRecord(w, r, zoneName)
		case http.MethodDelete:
			s.handleDeleteRecord(w, r, zoneName)
		default:
			s.writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
	case "soa":
		switch r.Method {
		case http.MethodGet:
			s.handleGetSOA(w, r, zoneName)
		case http.MethodPut:
			s.handleUpdateSOA(w, r, zoneName)
		default:
			s.writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
	case "export":
		if r.Method == http.MethodGet {
			s.handleExportZone(w, r, zoneName)
		} else {
			s.writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
	case "ptr-bulk":
		if r.Method == http.MethodPost {
			s.handleBulkPTR(w, r, zoneName)
		} else {
			s.writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
	case "ptr6-lookup":
		if r.Method == http.MethodGet {
			s.handlePtr6Lookup(w, r, zoneName)
		} else {
			s.writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
	default:
		s.writeError(w, http.StatusNotFound, "Not found")
	}
}

// handleGetZone returns details of a single zone.
func (s *Server) handleGetZone(w http.ResponseWriter, _ *http.Request, name string) {
	zs := NewZoneService(s.zoneManager)
	result, ok := zs.GetZone(name)
	if !ok {
		s.writeError(w, http.StatusNotFound, fmt.Sprintf("Zone %s not found", name))
		return
	}

	s.writeJSON(w, http.StatusOK, result)
}

// handleCreateZone creates a new zone.
// proposeZoneWrite routes a zone mutation through Raft consensus when the
// cluster runs in Raft mode, so the write replicates to every node before
// the API reports success. Returns:
//
//	routed=false → cluster is not in Raft mode; the caller performs its
//	               normal direct zoneManager write.
//	routed=true  → Raft handled it; ok=true means the change committed and
//	               applied locally (caller should emit its success response),
//	               ok=false means an HTTP error was already written (e.g. 421
//	               when this node is not the leader).
func (s *Server) proposeZoneWrite(w http.ResponseWriter, propose func() error) (routed, ok bool) {
	if s.cluster == nil || !s.cluster.IsRaftMode() {
		return false, false
	}
	if err := propose(); err != nil {
		if leader, isNL := s.cluster.IsNotLeaderError(err); isNL {
			msg := "not the Raft leader; retry the write against the current leader"
			if leader != "" {
				msg = "not the Raft leader; retry against " + leader
			}
			s.writeError(w, http.StatusMisdirectedRequest, msg)
			return true, false
		}
		s.writeError(w, http.StatusServiceUnavailable, sanitizeError(err, "Failed to replicate change"))
		return true, false
	}
	return true, true
}

// writeZone makes a zone change: through Raft in a Raft cluster, else on the
// local zone store. err is the zone store's refusal, the same in both modes
// (F958). ok is false when the change could not be replicated; the response has
// then been written.
func (s *Server) writeZone(w http.ResponseWriter, propose, local func() error) (ok bool, err error) {
	var refused *raft.ApplyError
	routed, ok := s.proposeZoneWrite(w, func() error {
		err := propose()
		if errors.As(err, &refused) {
			return nil // replicated; the caller answers the refusal
		}
		return err
	})
	switch {
	case !routed:
		return true, local()
	case ok && refused != nil:
		return true, refused.Err
	}
	return ok, nil
}

func (s *Server) handleCreateZone(w http.ResponseWriter, r *http.Request) {
	if s.requireOperator(w, r) {
		return
	}
	if s.zoneManager == nil {
		s.writeError(w, http.StatusServiceUnavailable, "Zone manager not available")
		return
	}

	// VULN-071: use MaxBytesReader to prevent unbounded body reading
	var req struct {
		Name        string   `json:"name"`
		TTL         uint32   `json:"ttl"`
		AdminEmail  string   `json:"admin_email"`
		Nameservers []string `json:"nameservers"`
		// Optional SOA timers (#19); omitted ones take the defaults below.
		Refresh *uint32 `json:"refresh"`
		Retry   *uint32 `json:"retry"`
		Expire  *uint32 `json:"expire"`
		Minimum *uint32 `json:"minimum"`
	}
	if !s.decode(w, r, &req) {
		return
	}

	if req.Name == "" {
		s.writeError(w, http.StatusBadRequest, "Zone name is required")
		return
	}
	if err := zone.ValidateRecordData(strings.TrimSuffix(req.Name, ".")+".", ""); err != nil {
		s.writeError(w, http.StatusBadRequest, "Invalid zone name: "+err.Error())
		return
	}
	if len(req.Nameservers) == 0 {
		s.writeError(w, http.StatusBadRequest, "At least one nameserver is required")
		return
	}
	rname, err := zone.SOAMailbox(req.AdminEmail, req.Name)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, sanitizeError(err, "Invalid admin email"))
		return
	}

	ttl := req.TTL
	if ttl == 0 {
		ttl = 3600
	}

	soa := &zone.SOARecord{
		TTL:     ttl,
		MName:   req.Nameservers[0],
		RName:   req.AdminEmail,
		Serial:  1,
		Refresh: 3600,
		Retry:   600,
		Expire:  604800,
		Minimum: 86400,
	}
	timers := zone.SOAUpdate{Refresh: req.Refresh, Retry: req.Retry, Expire: req.Expire, Minimum: req.Minimum}
	create := timers
	create.MName = &req.Nameservers[0]
	create.RName = &rname
	if err := create.ApplyTo(soa, req.Name); err != nil {
		s.writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := zone.ValidateSOA(soa); err != nil {
		s.writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	canonicalNS := make([]string, 0, len(req.Nameservers))
	canonicalNS = append(canonicalNS, soa.MName)
	for _, ns := range req.Nameservers[1:] {
		check := *soa
		if err := (zone.SOAUpdate{MName: &ns}).ApplyTo(&check, req.Name); err != nil {
			s.writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := zone.ValidateSOA(&check); err != nil {
			s.writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		canonicalNS = append(canonicalNS, check.MName)
	}

	var nsRecords []zone.NSRecord
	for _, ns := range canonicalNS {
		nsRecords = append(nsRecords, zone.NSRecord{
			TTL:     ttl,
			NSDName: ns,
		})
	}

	if ok, err := s.writeZone(w, func() error {
		return s.cluster.ProposeCreateZoneSOA(req.Name, ttl, req.AdminEmail, req.Nameservers, timers)
	}, func() error {
		return s.zoneManager.CreateZone(req.Name, ttl, soa, nsRecords)
	}); !ok {
		return
	} else if err != nil {
		s.writeError(w, http.StatusConflict, sanitizeError(err, "Failed to create zone"))
		return
	}

	// KV durability is handled by the zone.Manager mutation hook (installed
	// by KVPersistence.Enable), so every mutation path — REST, Raft
	// apply — persists automatically. Persistence is best-effort (logged,
	// not surfaced): previously these handlers returned 500 on a KV persist
	// failure even though the mutation had already succeeded in memory.

	s.writeJSON(w, http.StatusCreated, &MessageNameResponse{
		Message: fmt.Sprintf("Zone %s created", req.Name),
		Name:    req.Name,
	})
}

// handleDeleteZone deletes a zone.
func (s *Server) handleDeleteZone(w http.ResponseWriter, r *http.Request, name string) {
	if s.requireOperator(w, r) {
		return
	}
	if ok, err := s.writeZone(w, func() error {
		return s.cluster.ProposeDeleteZone(name)
	}, func() error {
		return s.zoneManager.DeleteZone(name)
	}); !ok {
		return
	} else if err != nil {
		// A zone that is still there is not "not found": a client would take
		// that for deleted (F1017).
		if _, ok := s.zoneManager.Get(name); ok {
			util.Warnf("api: deleting zone %s failed: %v", name, err)
			s.writeError(w, http.StatusInternalServerError, "Failed to delete zone")
			return
		}
		s.writeError(w, http.StatusNotFound, sanitizeError(err, "Failed to delete zone"))
		return
	}
	// KV removal handled by the zone.Manager mutation hook (deleted=true).

	s.writeJSON(w, http.StatusOK, &MessageResponse{
		Message: fmt.Sprintf("Zone %s deleted", name),
	})
}

// handleGetRecords returns records for a zone.
func (s *Server) handleGetRecords(w http.ResponseWriter, r *http.Request, zoneName string) {
	name := r.URL.Query().Get("name")

	records, err := s.zoneManager.GetRecords(zoneName, name)
	if err != nil {
		s.writeError(w, http.StatusNotFound, sanitizeError(err, "Not found"))
		return
	}

	// L-10: cap the response at RecordListMaxResults. Total reflects
	// the unfiltered record count; Truncated tells the client more
	// exist. A million-record reverse zone would otherwise build a
	// proportional JSON document and lock up the operator's browser.
	total := len(records)
	limit := total
	truncated := false
	if limit > RecordListMaxResults {
		limit = RecordListMaxResults
		truncated = true
	}
	resp := &RecordListResponse{
		Records:   make([]RecordItem, 0, limit),
		Total:     total,
		Truncated: truncated,
	}
	for _, r := range records[:limit] {
		resp.Records = append(resp.Records, RecordItem{
			Name:  r.Name,
			Type:  r.Type,
			TTL:   r.TTL,
			Class: r.Class,
			Data:  r.RData,
		})
	}

	s.writeJSON(w, http.StatusOK, resp)
}

// handleAddRecord adds a record to a zone.
func (s *Server) handleAddRecord(w http.ResponseWriter, r *http.Request, zoneName string) {
	if s.requireOperator(w, r) {
		return
	}
	// VULN-071: use MaxBytesReader to prevent unbounded body reading
	var req struct {
		Name string `json:"name"`
		Type string `json:"type"`
		TTL  uint32 `json:"ttl"`
		Data string `json:"data"`
	}
	if !s.decode(w, r, &req) {
		return
	}

	if req.Name == "" || req.Type == "" || req.Data == "" {
		s.writeError(w, http.StatusBadRequest, "name, type, and data are required")
		return
	}
	// F267: store the canonical type spelling and refuse a record the zone
	// file parser cannot read back.
	req.Type = strings.ToUpper(strings.TrimSpace(req.Type))
	req.Data = zone.QualifyRDataNames(req.Type, req.Data, zoneName)
	if err := validateRecordRoundTrip(req.Type, req.Data); err != nil {
		s.writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := zone.ValidateRecordOwner(req.Name, zoneName); err != nil {
		s.writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// F268: the SOA is owned by the zone (its serial is bumped on every
	// change); a second or replaced SOA record was never reflected in it.
	if req.Type == "SOA" {
		s.writeError(w, http.StatusBadRequest, soaManagedMessage)
		return
	}
	// F270: CNAME exclusivity (RFC 1034 §3.6.2, RFC 2181 §10.1) and no
	// duplicate RRs in an RRset (RFC 2181 §5).
	if status, msg := s.checkRecordAddConflict(zoneName, req.Name, req.Type, req.Data); status != 0 {
		s.writeError(w, status, msg)
		return
	}

	ttl := req.TTL
	if ttl == 0 {
		// Use zone's default TTL
		if z, ok := s.zoneManager.Get(zoneName); ok {
			ttl = z.GetDefaultTTL()
		}
		if ttl == 0 {
			ttl = 3600
		}
	}

	record := zone.Record{
		Name:  req.Name,
		Type:  req.Type,
		TTL:   ttl,
		Class: "IN",
		RData: req.Data,
	}

	if ok, err := s.writeZone(w, func() error {
		return s.cluster.ProposeAddRecord(zoneName, record.Name, record.Type, record.Class, record.TTL, record.RData)
	}, func() error {
		return s.zoneManager.AddRecord(zoneName, record)
	}); !ok {
		return
	} else if err != nil {
		if errors.Is(err, zone.ErrRecordExists) { // F718: lost a race with an identical add
			s.writeError(w, http.StatusConflict, fmt.Sprintf("record already exists: %s %s %s", record.Name, record.Type, record.RData))
			return
		}
		s.writeError(w, http.StatusNotFound, sanitizeError(err, "Not found"))
		return
	}

	s.writeJSON(w, http.StatusCreated, &MessageResponse{
		Message: "Record added",
	})
}

// handleUpdateRecord updates a record in a zone.
func (s *Server) handleUpdateRecord(w http.ResponseWriter, r *http.Request, zoneName string) {
	if s.requireOperator(w, r) {
		return
	}
	// VULN-071: use MaxBytesReader to prevent unbounded body reading
	var req struct {
		Name    string `json:"name"`
		Type    string `json:"type"`
		OldData string `json:"old_data"`
		// TTL is optional: omitted keeps the record's current TTL, while an
		// explicit 0 (no caching) is honoured.
		TTL  *uint32 `json:"ttl"`
		Data string  `json:"data"`
	}
	if !s.decode(w, r, &req) {
		return
	}

	if req.Name == "" || req.Type == "" || req.OldData == "" || req.Data == "" {
		s.writeError(w, http.StatusBadRequest, "name, type, old_data, and data are required")
		return
	}
	req.Type = strings.ToUpper(strings.TrimSpace(req.Type))
	req.Data = zone.QualifyRDataNames(req.Type, req.Data, zoneName)
	req.OldData = s.storedRData(zoneName, req.Name, req.Type, req.OldData)
	if err := validateRecordRoundTrip(req.Type, req.Data); err != nil { // F267
		s.writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// F268: an SOA edit was answered 200 and then silently reverted by the
	// serial bump, which rewrites the SOA record from the zone's SOA state.
	if req.Type == "SOA" {
		s.writeError(w, http.StatusBadRequest, soaManagedMessage)
		return
	}
	// F270: changing the data to that of another record in the RRset would
	// leave a duplicate RR. The record being replaced is no duplicate: a
	// record stored before its names were qualified differs from the new
	// data in text only (F730).
	if !zone.RDataEqual(req.Type, req.Data, req.OldData) && s.recordExists(zoneName, req.Name, req.Type, req.Data) {
		s.writeError(w, http.StatusConflict, fmt.Sprintf("record already exists: %s %s %s", req.Name, req.Type, req.Data))
		return
	}

	var ttl uint32
	if req.TTL != nil {
		ttl = *req.TTL
	} else if current, ok := s.currentRecordTTL(zoneName, req.Name, req.Type, req.OldData); ok {
		ttl = current
	} else {
		s.writeError(w, http.StatusNotFound, fmt.Sprintf("record not found: %s %s %s", req.Name, req.Type, req.OldData))
		return
	}

	newRecord := zone.Record{
		Name:  req.Name,
		Type:  req.Type,
		TTL:   ttl,
		Class: "IN",
		RData: req.Data,
	}

	if ok, err := s.writeZone(w, func() error {
		return s.cluster.ProposeUpdateRecord(zoneName, newRecord.Name, newRecord.Type, req.OldData, newRecord.Class, newRecord.TTL, newRecord.RData)
	}, func() error {
		return s.zoneManager.UpdateRecord(zoneName, req.Name, req.Type, req.OldData, newRecord)
	}); !ok {
		return
	} else if err != nil {
		s.writeError(w, http.StatusNotFound, sanitizeError(err, "Not found"))
		return
	}

	s.writeJSON(w, http.StatusOK, &MessageResponse{
		Message: "Record updated",
	})
}

// currentRecordTTL returns the TTL of the record an update targets, so an
// update that omits ttl keeps it instead of resetting it to 0.
func (s *Server) currentRecordTTL(zoneName, name, rtype, oldData string) (uint32, bool) {
	if s.zoneManager == nil {
		return 0, false
	}
	records, err := s.zoneManager.GetRecords(zoneName, name)
	if err != nil {
		return 0, false
	}
	for _, rec := range records {
		if strings.EqualFold(rec.Type, rtype) && (strings.EqualFold(rec.RData, oldData) || zone.RDataEqual(rtype, rec.RData, oldData)) {
			return rec.TTL, true
		}
	}
	return 0, false
}

// storedRData returns the stored RDATA of the name/rtype record that data
// names: data itself when it matches, otherwise the record matching data with
// its names qualified (QualifyRDataNames), so a client can address a record
// by the text it added it with. Without a match data is returned unchanged.
func (s *Server) storedRData(zoneName, name, rtype, data string) string {
	if s.zoneManager == nil {
		return data
	}
	records, err := s.zoneManager.GetRecords(zoneName, name)
	if err != nil {
		return data
	}
	qualified := zone.QualifyRDataNames(rtype, data, zoneName)
	for _, candidate := range []string{data, qualified} {
		for _, rec := range records {
			if strings.EqualFold(rec.Type, rtype) && zone.RDataEqual(rtype, rec.RData, candidate) {
				return rec.RData
			}
		}
	}
	return data
}

// handleDeleteRecord deletes a record from a zone.
func (s *Server) handleDeleteRecord(w http.ResponseWriter, r *http.Request, zoneName string) {
	if s.requireOperator(w, r) {
		return
	}
	// VULN-071: use MaxBytesReader to prevent unbounded body reading
	var req struct {
		Name string `json:"name"`
		Type string `json:"type"`
		// Data optionally names the single record to delete (the dashboard
		// sends it for single delete, bulk delete and rename). F419: with
		// data only that RR is removed (never widened to the RRset, F269);
		// without data the whole RRset is removed.
		Data string `json:"data"`
	}
	if !s.decode(w, r, &req) {
		return
	}

	if req.Name == "" || req.Type == "" {
		s.writeError(w, http.StatusBadRequest, "name and type are required")
		return
	}
	req.Type = strings.ToUpper(strings.TrimSpace(req.Type))
	existing, _ := s.zoneManager.GetRecords(zoneName, req.Name)
	// F268: deleting the SOA, or the whole apex NS RRset, removed it from the
	// live zone while the zone file kept writing it from the zone's SOA/NS
	// state — the server answered without SOA/NS until the next restart
	// silently brought them back.
	if req.Type == "SOA" {
		s.writeError(w, http.StatusBadRequest, soaManagedMessage)
		return
	}
	if req.Type == "NS" && recordsHaveType(existing, "SOA") {
		s.writeError(w, http.StatusBadRequest, "the zone apex NS RRset cannot be deleted; update the NS record instead")
		return
	}
	if strings.TrimSpace(req.Data) != "" {
		req.Data = s.storedRData(zoneName, req.Name, req.Type, req.Data)
		matched := false
		for _, rec := range existing {
			if strings.EqualFold(rec.Type, req.Type) && zone.RDataEqual(req.Type, rec.RData, req.Data) {
				matched = true
				break
			}
		}
		if !matched {
			s.writeError(w, http.StatusNotFound, fmt.Sprintf("record not found: %s %s %s", req.Name, req.Type, req.Data))
			return
		}
		// F419: delete exactly this RR; its siblings in the RRset stay.
		if ok, err := s.writeZone(w, func() error {
			return s.cluster.ProposeDeleteRecordData(zoneName, req.Name, req.Type, req.Data)
		}, func() error {
			return s.zoneManager.DeleteRecordData(zoneName, req.Name, req.Type, req.Data)
		}); !ok {
			return
		} else if err != nil {
			s.writeError(w, http.StatusNotFound, sanitizeError(err, "Not found"))
			return
		}
	} else if ok, err := s.writeZone(w, func() error {
		return s.cluster.ProposeDeleteRecord(zoneName, req.Name, req.Type)
	}, func() error {
		return s.zoneManager.DeleteRecord(zoneName, req.Name, req.Type)
	}); !ok {
		return
	} else if err != nil {
		s.writeError(w, http.StatusNotFound, sanitizeError(err, "Not found"))
		return
	}

	s.writeJSON(w, http.StatusOK, &MessageResponse{
		Message: "Record deleted",
	})
}

const soaManagedMessage = "the SOA record is managed by the server (its serial is bumped on every change) and cannot be added, edited, or deleted through the records API; edit its fields with PUT /api/v1/zones/{zone}/soa"

// handleGetSOA returns the zone's SOA fields.
func (s *Server) handleGetSOA(w http.ResponseWriter, _ *http.Request, zoneName string) {
	soa, err := s.zoneManager.SOA(zoneName)
	if err != nil {
		s.writeSOAError(w, err)
		return
	}
	s.writeJSON(w, http.StatusOK, soaDetail(soa))
}

// handleUpdateSOA changes the SOA fields the request sets (#19). The serial
// is not editable: the server bumps it, so secondaries are notified and
// transfer the change.
func (s *Server) handleUpdateSOA(w http.ResponseWriter, r *http.Request, zoneName string) {
	if s.requireOperator(w, r) {
		return
	}
	var req struct {
		MName   *string `json:"mname"`
		RName   *string `json:"rname"`
		TTL     *uint32 `json:"ttl"`
		Refresh *uint32 `json:"refresh"`
		Retry   *uint32 `json:"retry"`
		Expire  *uint32 `json:"expire"`
		Minimum *uint32 `json:"minimum"`
		Serial  *uint32 `json:"serial"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	if req.Serial != nil {
		s.writeError(w, http.StatusBadRequest, "the SOA serial is managed by the server and bumped on every change")
		return
	}
	u := zone.SOAUpdate{
		MName: req.MName, RName: req.RName, TTL: req.TTL,
		Refresh: req.Refresh, Retry: req.Retry, Expire: req.Expire, Minimum: req.Minimum,
	}
	// Validate here so a bad edit is a 400 before it reaches the Raft log;
	// the apply validates again against the zone as it is then.
	if _, err := s.zoneManager.PlanSOAUpdate(zoneName, u); err != nil {
		s.writeSOAError(w, err)
		return
	}

	if ok, err := s.writeZone(w, func() error {
		return s.cluster.ProposeUpdateSOA(zoneName, u)
	}, func() error {
		_, err := s.zoneManager.UpdateSOA(zoneName, u)
		return err
	}); !ok {
		return
	} else if err != nil {
		s.writeSOAError(w, err)
		return
	}

	soa, err := s.zoneManager.SOA(zoneName)
	if err != nil {
		s.writeSOAError(w, err)
		return
	}
	s.writeJSON(w, http.StatusOK, soaDetail(soa))
}

func (s *Server) writeSOAError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, zone.ErrZoneNotFound):
		s.writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, zone.ErrNoSOA):
		s.writeError(w, http.StatusConflict, err.Error())
	default:
		s.writeError(w, http.StatusBadRequest, err.Error())
	}
}

func soaDetail(soa zone.SOARecord) *SOADetail {
	return &SOADetail{
		MName:   soa.MName,
		RName:   soa.RName,
		TTL:     soa.TTL,
		Serial:  soa.Serial,
		Refresh: soa.Refresh,
		Retry:   soa.Retry,
		Expire:  soa.Expire,
		Minimum: soa.Minimum,
	}
}

// validateRecordRoundTrip rejects a record type/data pair that the zone file
// parser cannot read back. Every API mutation is written to the zone file in
// zone_dir, and startup aborts on any zone-file parse error, so a record the
// parser rejects (e.g. an unknown type) made the server fail to start (F267).
func validateRecordRoundTrip(rtype, data string) error {
	if rtype == "" || strings.ContainsAny(rtype, " \t\r\n;") {
		return fmt.Errorf("invalid record type %q", rtype)
	}
	if strings.ContainsAny(data, "\r\n\x00") {
		return fmt.Errorf("record data contains a control character")
	}
	z, err := zone.ParseFile("record", strings.NewReader("$ORIGIN validate.invalid.\n@ 0 IN "+rtype+" "+data+"\n"))
	if err != nil {
		return fmt.Errorf("unsupported record type or data: %s %s", rtype, data)
	}
	n := 0
	for _, recs := range z.Records {
		for _, rec := range recs {
			if !strings.EqualFold(rec.Type, rtype) {
				return fmt.Errorf("unsupported record type %q", rtype)
			}
			n++
		}
	}
	if n != 1 {
		return fmt.Errorf("unsupported record type or data: %s %s", rtype, data)
	}
	// F692: the zone parser tolerates trailing fields and comments, but the
	// stored text is served through ParseRDataText, which does not: a record it
	// rejects is silently never answered.
	if protocol.ParseRDataText(rtype, data) == nil {
		return fmt.Errorf("unsupported record type or data: %s %s", rtype, data)
	}
	return nil
}

func recordsHaveType(records []zone.Record, rtype string) bool {
	for _, rec := range records {
		if strings.EqualFold(rec.Type, rtype) {
			return true
		}
	}
	return false
}

// recordExists reports whether the RRset name/rtype already holds data.
func (s *Server) recordExists(zoneName, name, rtype, data string) bool {
	records, _ := s.zoneManager.GetRecords(zoneName, name)
	for _, rec := range records {
		if strings.EqualFold(rec.Type, rtype) && zone.RDataEqual(rtype, rec.RData, data) { // F695
			return true
		}
	}
	return false
}

// checkRecordAddConflict enforces, for a record about to be added, that a
// CNAME owner holds no other data (RFC 1034 §3.6.2, RFC 2181 §10.1; RRSIG and
// NSEC may accompany it, RFC 4035 §2.5), that a CNAME RRset is a singleton,
// and that an RRset holds no duplicate RR (RFC 2181 §5). It returns a zero
// status when the add may proceed (F270).
func (s *Server) checkRecordAddConflict(zoneName, name, rtype, data string) (int, string) {
	existing, _ := s.zoneManager.GetRecords(zoneName, name)
	cnameCompatible := func(t string) bool {
		t = strings.ToUpper(t)
		return t == "RRSIG" || t == "NSEC"
	}
	for _, rec := range existing {
		recType := strings.ToUpper(rec.Type)
		if recType == rtype && zone.RDataEqual(rtype, rec.RData, data) { // F695
			return http.StatusConflict, fmt.Sprintf("record already exists: %s %s %s", name, rtype, data)
		}
		if rtype == "CNAME" && !cnameCompatible(recType) {
			return http.StatusConflict, fmt.Sprintf("%s already has %s data; a CNAME cannot coexist with other records", name, recType)
		}
		if recType == "CNAME" && !cnameCompatible(rtype) {
			return http.StatusConflict, fmt.Sprintf("%s is a CNAME; other records cannot be added at that name", name)
		}
	}
	return 0, ""
}

// handleExportZone returns a zone in BIND format.
func (s *Server) handleExportZone(w http.ResponseWriter, _ *http.Request, zoneName string) {
	content, err := s.zoneManager.ExportZone(zoneName)
	if err != nil {
		s.writeError(w, http.StatusNotFound, sanitizeError(err, "Not found"))
		return
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	safeName := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '.' {
			return r
		}
		return '_'
	}, strings.TrimSuffix(zoneName, "."))
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s.zone\"", safeName))
	if _, err := w.Write([]byte(content)); err != nil {
		util.Warnf("api: failed to write zone export: %v", err)
	}
}

// handleBulkPTR handles bulk PTR record creation with CIDR pattern.
func (s *Server) handleBulkPTR(w http.ResponseWriter, r *http.Request, zoneName string) {
	if s.requireOperator(w, r) {
		return
	}
	// VULN-071: use MaxBytesReader to prevent unbounded body reading
	var req struct {
		CIDR     string `json:"cidr"`
		Pattern  string `json:"pattern"`
		Override bool   `json:"override"`
		AddA     bool   `json:"addA"`
		Preview  bool   `json:"preview"`
	}
	if !s.decode(w, r, &req) {
		return
	}

	if req.CIDR == "" || req.Pattern == "" {
		s.writeError(w, http.StatusBadRequest, "cidr and pattern are required")
		return
	}
	if len(req.Pattern) > maxBulkPTRPatternLength {
		s.writeError(w, http.StatusBadRequest, "pattern too long")
		return
	}

	_, ipNet, err := net.ParseCIDR(req.CIDR)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, fmt.Sprintf("Invalid CIDR: %v", err))
		return
	}

	// Check that it's IPv4
	ip4 := ipNet.IP.To4()
	if ip4 == nil {
		s.writeError(w, http.StatusBadRequest, "Only IPv4 CIDR is supported")
		return
	}

	// Generate all IPs in range
	ones, _ := ipNet.Mask.Size()
	numIPs := 1 << (32 - ones)
	if numIPs > 65536 {
		s.writeError(w, http.StatusBadRequest, "CIDR too large (max /16)")
		return
	}

	// Validate pattern has required placeholders [A], [B], [C], [D]
	if !strings.Contains(req.Pattern, "[A]") || !strings.Contains(req.Pattern, "[B]") ||
		!strings.Contains(req.Pattern, "[C]") || !strings.Contains(req.Pattern, "[D]") {
		s.writeError(w, http.StatusBadRequest, "Pattern must contain [A], [B], [C], [D] placeholders")
		return
	}

	z, ok := s.zoneManager.Get(zoneName)
	if !ok {
		s.writeError(w, http.StatusNotFound, fmt.Sprintf("Zone %s not found", zoneName))
		return
	}

	// Validate zone/CIDR compatibility
	zoneOrigin := z.GetOrigin()
	if _, err := validateZoneCIDRNetwork(zoneOrigin, ip4, ones); err != nil {
		s.writeError(w, http.StatusBadRequest, sanitizeError(err, "Invalid request"))
		return
	}

	// Analyze existing records (thread-safe, no explicit lock needed)
	existingPTR := z.RecordsByType("PTR")
	existingAByZone := map[string][]zone.Record{}

	changes := make([]ReverseDNSChange, 0, numIPs)
	add, addA, skip, override, overrideA := 0, 0, 0, 0, 0

	for i := 0; i < numIPs; i++ {
		ip := make(net.IP, 4)
		copy(ip, ip4)
		n := binary.BigEndian.Uint32(ip)
		binary.BigEndian.PutUint32(ip, n+uint32(i))

		a, b, c, d := ip[0], ip[1], ip[2], ip[3]
		ptrName := strings.ReplaceAll(strings.ReplaceAll(
			strings.ReplaceAll(strings.ReplaceAll(req.Pattern,
				"[A]", fmt.Sprintf("%d", a)),
				"[B]", fmt.Sprintf("%d", b)),
			"[C]", fmt.Sprintf("%d", c)),
			"[D]", fmt.Sprintf("%d", d))
		// Pattern names are host names, not names relative to the reverse
		// zone: without the trailing dot "host-1.example.com" was stored as
		// "host-1.example.com.2.0.192.in-addr.arpa.".
		ptrName = strings.ToLower(ptrName)
		if !strings.HasSuffix(ptrName, ".") {
			ptrName += "."
		}
		if _, err := protocol.ParseName(ptrName); err != nil {
			s.writeError(w, http.StatusBadRequest, fmt.Sprintf("Pattern produces an invalid host name %q", ptrName))
			return
		}

		// A records belong in the forward zone that is authoritative for
		// the host name.
		var aZone string
		if req.AddA {
			fz, ok := s.closestZone(ptrName)
			if !ok {
				s.writeError(w, http.StatusBadRequest, fmt.Sprintf("No zone is authoritative for %s; create the forward zone before adding A records", ptrName))
				return
			}
			aZone = fz.GetOrigin()
			if _, seen := existingAByZone[aZone]; !seen {
				existingAByZone[aZone] = fz.RecordsByType("A")
			}
		}

		// Compute relative PTR record name within the zone
		revRecord := reverseIPv4Relative(ip.String(), zoneOrigin, ones)

		// Check existing PTR using relative name
		var oldPTR string
		ptrExist := false
		for _, rec := range existingPTR {
			if bulkPTROwnerMatches(rec.Name, revRecord, zoneOrigin) {
				ptrExist = true
				oldPTR = rec.RData
				break
			}
		}

		// Check existing A
		var oldA string
		aExist := false
		if req.AddA {
			for _, rec := range existingAByZone[aZone] {
				if bulkPTROwnerMatches(rec.Name, ptrName, aZone) {
					aExist = true
					oldA = rec.RData
					break
				}
			}
		}

		ch := ReverseDNSChange{
			IP:        ip.String(),
			PTRName:   ptrName,
			Action:    "add",
			PTRExist:  ptrExist,
			RevRecord: revRecord,
		}

		if ptrExist && !req.Override {
			ch.Action = "skip"
			ch.OldPTR = oldPTR
			skip++
		} else if ptrExist && req.Override {
			ch.Action = "override"
			ch.OldPTR = oldPTR
			override++
		} else {
			add++
		}

		if req.AddA {
			ch.AName = ptrName
			ch.AZone = aZone
			ch.AExist = aExist
			if aExist && !req.Override {
				ch.OldA = oldA
			} else if aExist && req.Override {
				ch.OldA = oldA
				overrideA++
			} else if !aExist && ch.Action != "skip" {
				// Skip entries are not applied at all (no PTR, no A),
				// so they must not be counted as pending A additions.
				addA++
			}
		}

		changes = append(changes, ch)
	}

	// If preview, return just the analysis
	if req.Preview {
		s.writeJSON(w, http.StatusOK, ReverseDNSPreviewResponse{
			Preview:      true,
			Total:        numIPs,
			WillAdd:      add,
			WillAddA:     addA,
			WillSkip:     skip,
			WillOverride: override + overrideA,
			Changes:      changes,
		})
		return
	}

	// Actually apply changes.
	//
	// Every mutation below is routed through proposeZoneWrite so that, in
	// Raft mode, the write is replicated through consensus — and, when this
	// node is not the leader, proposeZoneWrite has already written the
	// 421/503 error and applied nothing, so we abort the batch untouched.
	// Mutating zoneManager directly (the previous behavior) bypassed consensus
	// entirely: the bulk write landed on the receiving node's local zone store
	// only, was never replicated to the rest of the cluster, and was silently
	// accepted even on a follower — the divergence the single-record endpoints
	// in this file already prevent.
	added, addedA, exists, existsA, skipped := 0, 0, 0, 0, 0
	for _, ch := range changes {
		if ch.Action == "skip" {
			// Non-override mode with an existing PTR: do not mutate anything
			// for this entry — neither the PTR nor a forward A record.
			skipped++
			continue
		}
		if ch.Action == "override" || ch.Action == "add" {
			if ch.PTRExist {
				if ok, err := s.writeZone(w, func() error {
					return s.cluster.ProposeDeleteRecord(zoneName, ch.RevRecord, "PTR")
				}, func() error {
					return s.zoneManager.DeleteRecord(zoneName, ch.RevRecord, "PTR")
				}); !ok {
					return
				} else if err != nil {
					s.writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to delete existing PTR record: %v", err))
					return
				}
			}
			ptrRec := zone.Record{
				Name:  ch.RevRecord,
				Type:  "PTR",
				Class: "IN",
				TTL:   3600,
				RData: ch.PTRName,
			}
			if ok, err := s.writeZone(w, func() error {
				return s.cluster.ProposeAddRecord(zoneName, ptrRec.Name, ptrRec.Type, ptrRec.Class, ptrRec.TTL, ptrRec.RData)
			}, func() error {
				return s.zoneManager.AddRecord(zoneName, ptrRec)
			}); !ok {
				return
			} else if err != nil {
				exists++
			} else {
				added++
			}
		}

		if req.AddA && ch.AName != "" {
			if ch.AExist {
				if !req.Override {
					existsA++
					continue
				}
				if ok, err := s.writeZone(w, func() error {
					return s.cluster.ProposeDeleteRecord(ch.AZone, ch.AName, "A")
				}, func() error {
					return s.zoneManager.DeleteRecord(ch.AZone, ch.AName, "A")
				}); !ok {
					return
				} else if err != nil {
					s.writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to delete existing A record: %v", err))
					return
				}
			}
			aRec := zone.Record{
				Name:  ch.AName,
				Type:  "A",
				Class: "IN",
				TTL:   3600,
				RData: ch.IP,
			}
			if ok, err := s.writeZone(w, func() error {
				return s.cluster.ProposeAddRecord(ch.AZone, aRec.Name, aRec.Type, aRec.Class, aRec.TTL, aRec.RData)
			}, func() error {
				return s.zoneManager.AddRecord(ch.AZone, aRec)
			}); !ok {
				return
			} else if err != nil {
				existsA++
			} else {
				addedA++
			}
		}
	}

	// Audit log
	util.Infof("bulk-ptr: zone=%s cidr=%s pattern=%s override=%v addA=%v added=%d addedA=%d skipped=%d exists=%d",
		zoneName, req.CIDR, req.Pattern, req.Override, req.AddA, added, addedA, skipped, exists)

	s.writeJSON(w, http.StatusOK, BulkPTRResultResponse{
		Added:   added,
		AddedA:  addedA,
		Exists:  exists,
		ExistsA: existsA,
		Skipped: skipped,
	})
}

// closestZone returns the most specific loaded zone that contains name.
func (s *Server) closestZone(name string) (*zone.Zone, bool) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	for {
		if z, ok := s.zoneManager.Get(name + "."); ok {
			return z, true
		}
		i := strings.IndexByte(name, '.')
		if i < 0 {
			return nil, false
		}
		name = name[i+1:]
	}
}

func bulkPTROwnerMatches(recordName, owner, zoneOrigin string) bool {
	recordName = strings.TrimSuffix(strings.ToLower(recordName), ".")
	owner = strings.TrimSuffix(strings.ToLower(owner), ".")
	if recordName == owner {
		return true
	}

	zoneOrigin = strings.TrimSuffix(strings.ToLower(zoneOrigin), ".")
	if zoneOrigin == "" || owner == zoneOrigin || strings.HasSuffix(owner, "."+zoneOrigin) {
		return false
	}
	return recordName == owner+"."+zoneOrigin
}

// handlePtr6Lookup performs a reverse lookup for an IPv6 address.
// This is a query-only operation - it does not create records.
// Query: GET /api/v1/zones/{zone}/ptr6-lookup?ip=<ipv6-address>
func (s *Server) handlePtr6Lookup(w http.ResponseWriter, r *http.Request, zoneName string) {
	ipStr := r.URL.Query().Get("ip")
	if ipStr == "" {
		s.writeError(w, http.StatusBadRequest, "IP parameter is required")
		return
	}

	// Parse IPv6 address
	ip := net.ParseIP(ipStr)
	if ip == nil || ip.To4() != nil {
		s.writeError(w, http.StatusBadRequest, "Invalid IPv6 address")
		return
	}

	// Verify zone exists and is an IPv6 reverse zone
	z, ok := s.zoneManager.Get(zoneName)
	if !ok {
		s.writeError(w, http.StatusNotFound, fmt.Sprintf("Zone %s not found", zoneName))
		return
	}

	// Check if zone is an ip6.arpa zone
	if !strings.HasSuffix(z.GetOrigin(), "ip6.arpa.") {
		s.writeError(w, http.StatusBadRequest, "Zone is not an IPv6 reverse zone (must end with ip6.arpa.)")
		return
	}

	// Compute the IPv6 reverse name (nibble-based)
	// 2001:db8::1 -> 1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa
	ptrName := reverseIPv6(ip)

	// Search for PTR record (thread-safe via RecordsByType)
	zoneOrigin := z.GetOrigin()
	for _, rec := range z.RecordsByType("PTR") {
		target := ptrName + "."
		if bulkPTROwnerMatches(rec.Name, ptrName, zoneOrigin) {
			s.writeJSON(w, http.StatusOK, PTRLookupResponse{
				IP:      ipStr,
				PTR:     ptrName,
				PTRFQDN: target,
				Target:  rec.RData,
				TTL:     rec.TTL,
				Found:   true,
			})
			return
		}
	}

	// Not found
	s.writeJSON(w, http.StatusOK, PTRLookupResponse{
		IP:      ipStr,
		PTR:     ptrName,
		PTRFQDN: ptrName + ".",
		Found:   false,
	})
}

// reverseIPv6 computes the ip6.arpa reverse lookup name for an IPv6 address.
// Each nibble (4 bits) of the IPv6 address becomes a label in the reverse tree.
func (s *Server) handleZoneReload(w http.ResponseWriter, r *http.Request) {
	if s.requireMethod(w, r, http.MethodPost) {
		return
	}
	if s.requireAdmin(w, r) {
		return
	}

	zoneName := r.URL.Query().Get("zone")
	if zoneName == "" {
		s.writeError(w, http.StatusBadRequest, "Missing zone parameter")
		return
	}

	if s.zoneManager == nil {
		s.writeError(w, http.StatusServiceUnavailable, "Zone manager not available")
		return
	}

	if err := s.zoneManager.Reload(zoneName); err != nil {
		s.writeError(w, http.StatusInternalServerError, sanitizeError(err, "Failed to reload zone"))
		return
	}

	s.writeJSON(w, http.StatusOK, &MessageResponse{
		Message: fmt.Sprintf("Zone %s reloaded", zoneName),
	})
}

// handleCacheStats returns cache statistics.
