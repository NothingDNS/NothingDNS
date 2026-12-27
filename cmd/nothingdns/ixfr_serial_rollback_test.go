package main

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/transfer"
	"github.com/nothingdns/nothingdns/internal/zone"
)

// Two UPDATEs are journaled, then the zone's serial goes back and API edits
// bring it to the last journaled serial again. The journal describes another
// history of the zone: a secondary that asks from the first UPDATE's serial must
// not be sent it (F961).
func TestIXFRJournal_SerialWentBack(t *testing.T) {
	const origin = "example.com."
	reparse := func(t *testing.T, text string) *zone.Zone {
		t.Helper()
		z, err := zone.ParseFile(origin, strings.NewReader(text))
		if err != nil {
			t.Fatal(err)
		}
		return z
	}
	reload := func(t *testing.T, h *integratedHandler, zm *zone.Manager, _ *transfer.KVJournalStore, text string) {
		z := reparse(t, text)
		h.zonesMu.Lock()
		h.zones[origin] = z
		h.zonesMu.Unlock()
		zm.LoadZone(z, "")
		h.RebuildZoneTree()
	}
	for _, tc := range []struct {
		name   string
		goBack func(t *testing.T, h *integratedHandler, zm *zone.Manager, store *transfer.KVJournalStore, first string)
	}{
		{"control: nothing went back", nil},
		{"zone deleted and created again", func(t *testing.T, h *integratedHandler, zm *zone.Manager, _ *transfer.KVJournalStore, _ string) {
			if err := zm.DeleteZone(origin); err != nil {
				t.Fatal(err)
			}
			soa := &zone.SOARecord{TTL: 300, MName: "ns1.example.com.", RName: "admin.example.com.", Serial: 1, Refresh: 3600, Retry: 600, Expire: 86400, Minimum: 300}
			if err := zm.CreateZone(origin, 300, soa, []zone.NSRecord{{TTL: 300, NSDName: "ns1.example.com."}}); err != nil {
				t.Fatal(err)
			}
		}},
		{"older zone file reloaded", reload},
		{"older zone file at a restart", func(t *testing.T, h *integratedHandler, zm *zone.Manager, store *transfer.KVJournalStore, first string) {
			// A new server with an empty memory and the journal on disk.
			if e, err := store.LoadEntries(origin); err != nil || len(e) != 2 {
				t.Fatalf("journal on disk: %d entries, %v", len(e), err)
			}
			h.transfer.IXFRServer = transfer.NewIXFRServer(h.transfer.AXFRServer)
			h.transfer.IXFRServer.SetJournalStore(store)
			reload(t, h, zm, store, first)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, zm := zoneDelBoot(t)
			z := h.zones[origin]
			store, err := transfer.OpenKVJournalStore(filepath.Join(filepath.Dir(zm.ZoneFile(origin)), "data"))
			if err != nil {
				t.Fatal(err)
			}
			add := func(name, ip string) []transfer.UpdateOperation {
				return []transfer.UpdateOperation{ixfrReplOp(name, protocol.TypeA, 60, ip, transfer.UpdateOpAdd)}
			}
			ixfrReplUpdate(t, h, z, add("one.example.com.", "192.0.2.61"))
			firstText, err := zone.WriteZone(z)
			if err != nil {
				t.Fatal(err)
			}
			first, firstSerial := ixfrReplSet(z), z.SOA.Serial
			ixfrReplUpdate(t, h, z, add("two.example.com.", "192.0.2.62"))
			last := z.SOA.Serial

			if tc.goBack != nil {
				tc.goBack(t, h, zm, store, firstText)
				// XoT reads the journal from the disk.
				if e, err := store.LoadEntries(origin); err != nil || len(e) != 0 {
					t.Errorf("EXPECTED no journal on disk, ACTUAL %d entries, %v", len(e), err)
				}
				z = h.zones[origin]
				for i := 0; z.SOA.Serial != last; i++ {
					if i > 5 {
						t.Fatalf("serial %d never came to %d", z.SOA.Serial, last)
					}
					if err := zm.AddRecord(origin, zone.Record{Name: "api.example.com.", TTL: 60, Class: "IN", Type: "A", RData: "192.0.2." + string(rune('1'+i))}); err != nil {
						t.Fatal(err)
					}
				}
			}
			if want, got := ixfrReplSet(z), ixfrReplReplay(t, h, first, firstSerial); !reflect.DeepEqual(got, want) {
				t.Errorf("secondary at the primary's serial %d has another zone\n EXPECTED %v\n ACTUAL   %v", last, want, got)
			}
		})
	}
}
