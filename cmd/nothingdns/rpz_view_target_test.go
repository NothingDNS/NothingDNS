package main

import (
	"testing"

	"github.com/nothingdns/nothingdns/internal/filter"
	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/rpz"
	"github.com/nothingdns/nothingdns/internal/zone"
)

// The target of an RPZ CNAME rule gets the address the client's view has for
// it, as when the client asks for the target itself or follows a CNAME in a
// zone. It was looked up outside the view (F966).
func TestRPZCNAMETargetInView(t *testing.T) {
	portal := func(addr string) []zone.Record {
		return []zone.Record{
			{Name: "corp.test.", Type: "SOA", TTL: 300, RData: "ns1.corp.test. h.corp.test. 1 3600 600 604800 300"},
			{Name: "portal.corp.test.", Type: "A", TTL: 300, RData: addr},
			{Name: "alias.corp.test.", Type: "CNAME", TTL: 300, RData: "portal.corp.test."},
		}
	}
	for _, c := range []struct {
		name, matchClients, addr string
	}{
		{"client in the view", "192.0.2.0/24", "10.0.0.4"},
		{"client in no view (control)", "198.51.100.0/24", "203.0.113.4"},
	} {
		t.Run(c.name, func(t *testing.T) {
			inside := newTestHandler()
			addZoneRecords(t, inside, "corp.test.", portal("10.0.0.4"))
			h := newTestHandler()
			addZoneRecords(t, h, "corp.test.", portal("203.0.113.4"))
			sh, err := filter.NewSplitHorizon([]filter.ViewConfig{{Name: "internal", MatchClients: []string{c.matchClients}}})
			if err != nil {
				t.Fatal(err)
			}
			h.splitHorizon = sh
			h.viewZones = map[string]map[string]*zone.Zone{"internal": inside.zones}
			h.security.RPZEngine = rpz.NewEngine(rpz.Config{Enabled: true})
			h.security.RPZEngine.AddQNAMERule("bad.test.", rpz.ActionCNAME, "portal.corp.test.")

			for _, q := range []struct{ name, want string }{
				{"portal.corp.test.", "NOERROR | portal.corp.test. A " + c.addr},                                           // control
				{"alias.corp.test.", "NOERROR | alias.corp.test. CNAME portal.corp.test. | portal.corp.test. A " + c.addr}, // control
				{"bad.test.", "NOERROR | bad.test. CNAME portal.corp.test. | portal.corp.test. A " + c.addr},
			} {
				if got := geoAsk(t, h, q.name, protocol.TypeA); got != q.want {
					t.Errorf("%s A\n EXPECTED %s\n ACTUAL   %s", q.name, q.want, got)
				}
			}

			// A client outside the view, after one inside it, gets the public address.
			w := newCaptureWriter("203.0.113.200", "udp")
			h.ServeDNS(w, newTestQuery(t, "bad.test.", protocol.TypeA))
			if n := len(w.msg.Answers); n != 2 || w.msg.Answers[1].Data.String() != "203.0.113.4" {
				t.Errorf("outside client: %v", w.msg.Answers)
			}
		})
	}
}
