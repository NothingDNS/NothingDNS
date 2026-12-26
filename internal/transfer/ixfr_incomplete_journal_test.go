package transfer

import (
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/zone"
)

// ixfrAnswers returns the answers of the IXFR server and of the XoT server,
// which reads the journal store, to a client at clientSerial.
func ixfrAnswers(t *testing.T, z *zone.Zone, journal []*IXFRJournalEntry, clientSerial uint32) map[string][]*protocol.ResourceRecord {
	t.Helper()
	axfr := NewAXFRServer(nil, WithAllowList([]string{"127.0.0.0/8"}))
	axfr.AddZone(z)
	srv := NewIXFRServer(axfr)
	for _, e := range journal {
		srv.RecordChange(z.Origin, e.OldSerial, e.Serial, e.Added, e.Deleted)
	}
	plain, err := srv.HandleIXFR(rrRequest(t, clientSerial), net.ParseIP(rrClientIP))
	if err != nil {
		t.Fatalf("HandleIXFR: %v", err)
	}
	xot := &XoTServer{
		zones:   map[string]*zone.Zone{strings.ToLower(z.Origin): z},
		zonesMu: &sync.RWMutex{},
		stopCh:  make(chan struct{}),
	}
	xot.SetJournalStore(&xot037JournalStore{entries: journal})
	overTLS, err := xot.generateIXFRRecords(z, clientSerial)
	if err != nil {
		t.Fatalf("generateIXFRRecords: %v", err)
	}
	return map[string][]*protocol.ResourceRecord{"IXFR": plain, "XoT": overTLS}
}

// A journal that cannot describe the whole change from the client's version to
// the current one must be answered with the full zone (RFC 1995 §4), over plain
// TCP and XoT alike. "static" is in the zone but in no journal entry.
func TestIXFR_IncompleteJournalSendsTheFullZone(t *testing.T) {
	add := func(old, serial uint32, name string, rrtype uint16) *IXFRJournalEntry {
		return &IXFRJournalEntry{OldSerial: old, Serial: serial, Added: []zone.RecordChange{
			{Name: name + "." + rrZoneOrigin, Type: rrtype, TTL: 300, RData: "192.0.2.9"}}}
	}
	const a = uint16(protocol.TypeA)
	complete := []*IXFRJournalEntry{add(8, 9, "x", a), add(9, 10, "y", a), add(10, 11, "z", a)}
	for _, tc := range []struct {
		name     string
		journal  []*IXFRJournalEntry
		client   uint32
		zonemd   bool
		wantFull bool
	}{
		{"complete", complete, 8, false, false},
		{"gap before the client's version", []*IXFRJournalEntry{add(5, 6, "w", a), complete[1], complete[2]}, 9, false, false},
		{"gap after the client's version (F945)", []*IXFRJournalEntry{complete[0], complete[2]}, 8, false, true},
		{"gap at the client's version (F945)", []*IXFRJournalEntry{complete[0], complete[2]}, 9, false, true},
		{"older than the journal", complete, 7, false, true},
		{"entry without a usable type (F946)", []*IXFRJournalEntry{complete[0], add(9, 10, "y", 0), complete[2]}, 8, false, true},
		{"zone with a ZONEMD record (F947)", complete, 8, true, true},
		{"up to date with a ZONEMD record", complete, 11, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			z := rrZone(11)
			if tc.zonemd {
				md, err := zone.ComputeZoneMD(z, zone.ZONEMDSHA384)
				if err != nil {
					t.Fatalf("ComputeZoneMD: %v", err)
				}
				z.ZONEMD = md
			}
			for server, records := range ixfrAnswers(t, z, tc.journal, tc.client) {
				if got := rrHasA(records, "static."+rrZoneOrigin); got != tc.wantFull {
					t.Errorf("%s: full zone sent = %v, want %v: %v", server, got, tc.wantFull, rrOwners(records))
				}
			}
		})
	}
}
