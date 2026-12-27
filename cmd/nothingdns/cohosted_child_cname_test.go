package main

import (
	"testing"

	"github.com/nothingdns/nothingdns/internal/filter"
	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/zone"
)

// With a parent zone and its child on the same server, a CNAME in the child is
// followed. The query went on to the parent instead, which answered with a
// referral to the child, or NXDOMAIN without a delegation (F964).
func TestCNAMEInChildOfHostedParent(t *testing.T) {
	soa := func(o string) zone.Record {
		return zone.Record{Name: o, Type: "SOA", TTL: 300, RData: "ns1." + o + " h." + o + " 1 3600 600 604800 300"}
	}
	child := []zone.Record{
		soa("child.parent.test."),
		{Name: "www.child.parent.test.", Type: "CNAME", TTL: 300, RData: "host.child.parent.test."},
		{Name: "up.child.parent.test.", Type: "CNAME", TTL: 300, RData: "host.parent.test."},
		{Name: "host.child.parent.test.", Type: "A", TTL: 300, RData: "192.0.2.7"},
	}
	undelegated := []zone.Record{soa("parent.test."), {Name: "host.parent.test.", Type: "A", TTL: 300, RData: "192.0.2.8"}}
	delegated := append([]zone.Record{{Name: "child.parent.test.", Type: "NS", TTL: 300, RData: "ns1.child.parent.test."}}, undelegated...)
	for _, parent := range []struct {
		name    string
		records []zone.Record
	}{{"no parent (control)", nil}, {"delegating parent", delegated}, {"parent without delegation", undelegated}} {
		for _, view := range []bool{false, true} {
			name := parent.name
			if view {
				name += ", view"
			}
			t.Run(name, func(t *testing.T) {
				h := newTestHandler()
				addZoneRecords(t, h, "child.parent.test.", child)
				if parent.records != nil {
					addZoneRecords(t, h, "parent.test.", parent.records)
				}
				if view {
					sh, err := filter.NewSplitHorizon([]filter.ViewConfig{{Name: "all", MatchClients: []string{"any"}}})
					if err != nil {
						t.Fatal(err)
					}
					zones := h.zones
					h = newTestHandler()
					h.splitHorizon = sh
					h.viewZones = map[string]map[string]*zone.Zone{"all": zones}
				}
				want := map[string]string{
					"host.child.parent.test.": "NOERROR | host.child.parent.test. A 192.0.2.7",
					"www.child.parent.test.":  "NOERROR | www.child.parent.test. CNAME host.child.parent.test. | host.child.parent.test. A 192.0.2.7",
				}
				if parent.records != nil {
					want["up.child.parent.test."] = "NOERROR | up.child.parent.test. CNAME host.parent.test. | host.parent.test. A 192.0.2.8"
				}
				for q, w := range want {
					if got := geoAsk(t, h, q, protocol.TypeA); got != w {
						t.Errorf("%s A\n EXPECTED %s\n ACTUAL   %s", q, w, got)
					}
				}
			})
		}
	}
}
