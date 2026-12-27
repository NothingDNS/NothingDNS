package main

import (
	"testing"

	"github.com/nothingdns/nothingdns/internal/dns64"
	"github.com/nothingdns/nothingdns/internal/filter"
	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/zone"
)

// The target of a wildcard CNAME or a DNAME is answered by the zone a plain
// CNAME's target is: the most specific one, inside the view that answered. Only
// the alias's own zone was asked, then the zones outside the view (F965).
func TestWildcardAndDNAMETargetInAnotherZone(t *testing.T) {
	soa := func(o string) zone.Record {
		return zone.Record{Name: o, Type: "SOA", TTL: 300, RData: "ns1." + o + " h." + o + " 1 3600 600 604800 300"}
	}
	rec := func(name, typ, data string) zone.Record {
		return zone.Record{Name: name, Type: typ, TTL: 300, RData: data}
	}
	aliases := func(prefix, target string) []zone.Record {
		return []zone.Record{
			rec(prefix+".corp.test.", "CNAME", "host."+target),
			rec("*."+prefix+"w.corp.test.", "CNAME", "host."+target),
			rec(prefix+"d.corp.test.", "DNAME", target),
		}
	}
	zones := map[string][]zone.Record{
		"corp.test.": append(append(append([]zone.Record{
			soa("corp.test."),
			rec("host.corp.test.", "A", "192.0.2.1"),
			rec("cut.corp.test.", "NS", "ns1.cut.corp.test."),
		}, aliases("own", "corp.test.")...), aliases("child", "sub.corp.test.")...),
			append(aliases("deleg", "cut.corp.test."), aliases("other", "other.test.")...)...),
		"sub.corp.test.": {soa("sub.corp.test."), rec("host.sub.corp.test.", "A", "192.0.2.2")},
		"cut.corp.test.": {soa("cut.corp.test."), rec("host.cut.corp.test.", "A", "192.0.2.3")},
		"other.test.":    {soa("other.test."), rec("host.other.test.", "A", "192.0.2.4")},
	}
	// Outside the view: the public side of the same name.
	public := []zone.Record{soa("other.test."), rec("host.other.test.", "A", "203.0.113.4")}

	for _, view := range []bool{false, true} {
		h := newTestHandler()
		for origin, records := range zones {
			addZoneRecords(t, h, origin, records)
		}
		if view {
			sh, err := filter.NewSplitHorizon([]filter.ViewConfig{{Name: "all", MatchClients: []string{"any"}}})
			if err != nil {
				t.Fatal(err)
			}
			viewZones := h.zones
			h = newTestHandler()
			addZoneRecords(t, h, "other.test.", public)
			h.splitHorizon = sh
			h.viewZones = map[string]map[string]*zone.Zone{"all": viewZones}
		}
		for _, c := range []struct{ prefix, target, addr string }{
			{"own", "corp.test.", "192.0.2.1"}, // control
			{"child", "sub.corp.test.", "192.0.2.2"},
			{"deleg", "cut.corp.test.", "192.0.2.3"},
			{"other", "other.test.", "192.0.2.4"},
		} {
			end := " CNAME host." + c.target + " | host." + c.target + " A " + c.addr
			plain, wild, dname := c.prefix+".corp.test.", "x."+c.prefix+"w.corp.test.", c.prefix+"d.corp.test."
			for _, q := range []struct{ name, want string }{
				{plain, "NOERROR | " + plain + end}, // control
				{wild, "NOERROR | " + wild + end},
				{"host." + dname, "NOERROR | " + dname + " DNAME " + c.target + " | host." + dname + end},
			} {
				if got := geoAsk(t, h, q.name, protocol.TypeA); got != q.want {
					t.Errorf("view=%v %s A\n EXPECTED %s\n ACTUAL   %s", view, q.name, q.want, got)
				}
			}
		}

		// DNS64 asks for the A records of the same alias in a second step.
		synth, err := dns64.NewSynthesizer("64:ff9b::", 96)
		if err != nil {
			t.Fatal(err)
		}
		h.security.DNS64Synth = synth
		for _, name := range []string{"other.corp.test.", "x.otherw.corp.test."} { // the first is a control
			want := "NOERROR | " + name + " CNAME host.other.test. | host.other.test. AAAA 64:ff9b::c000:204"
			if got := geoAsk(t, h, name, protocol.TypeAAAA); got != want {
				t.Errorf("view=%v %s AAAA with DNS64\n EXPECTED %s\n ACTUAL   %s", view, name, want, got)
			}
		}
	}
}
