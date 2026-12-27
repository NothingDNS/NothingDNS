package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/nothingdns/nothingdns/internal/dns64"
	"github.com/nothingdns/nothingdns/internal/dnssec"
	"github.com/nothingdns/nothingdns/internal/filter"
	"github.com/nothingdns/nothingdns/internal/geodns"
	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/zone"
)

// geoAsk returns "rcode [name TYPE data ...]" for a plain query.
func geoAsk(t *testing.T, h *integratedHandler, name string, qtype uint16) string {
	t.Helper()
	w := newCaptureWriter("192.0.2.100", "udp")
	h.ServeDNS(w, newTestQuery(t, name, qtype))
	if w.msg == nil {
		return "no response"
	}
	out := []string{protocol.RcodeString(int(w.msg.Header.Flags.RCODE))}
	for _, rr := range w.msg.Answers {
		out = append(out, fmt.Sprintf("%s %s %s", rr.Name, protocol.TypeString(rr.Type), rr.Data))
	}
	return strings.Join(out, " | ")
}

func geoChainRecords() []zone.Record {
	return []zone.Record{
		{Name: "geo.test.", Type: "SOA", TTL: 300, RData: "ns1.geo.test. h.geo.test. 1 3600 600 604800 300"},
		{Name: "geo.test.", Type: "NS", TTL: 300, RData: "ns1.geo.test."},
		{Name: "cdn.geo.test.", Type: "A", TTL: 300, RData: "192.0.2.1"},
		{Name: "www.geo.test.", Type: "CNAME", TTL: 300, RData: "cdn.geo.test."},
		{Name: "only.geo.test.", Type: "CNAME", TTL: 300, RData: "ruleonly.geo.test."},
		{Name: "*.w.geo.test.", Type: "CNAME", TTL: 300, RData: "cdn.geo.test."},
		{Name: "d.geo.test.", Type: "DNAME", TTL: 300, RData: "geo.test."},
		{Name: "plain.geo.test.", Type: "CNAME", TTL: 300, RData: "host.geo.test."},
		{Name: "host.geo.test.", Type: "A", TTL: 300, RData: "192.0.2.7"},
		{Name: "steer.geo.test.", Type: "CNAME", TTL: 300, RData: "host.geo.test."},
		{Name: "tosteer.geo.test.", Type: "CNAME", TTL: 300, RData: "steer.geo.test."},
		{Name: "mail.geo.test.", Type: "MX", TTL: 300, RData: "10 host.geo.test."},
	}
}

func geoChainEngine() *geodns.Engine {
	geo := geodns.NewEngine(geodns.Config{Enabled: true})
	geo.SetRule("cdn.geo.test.", "A", &geodns.GeoRecord{Default: "192.0.2.50", Type: "A"})
	geo.SetRule("ruleonly.geo.test.", "A", &geodns.GeoRecord{Default: "192.0.2.51", Type: "A"})
	geo.SetRule("steer.geo.test.", "CNAME", &geodns.GeoRecord{Default: "cdn.geo.test.", Type: "CNAME"})
	geo.SetRule("newalias.geo.test.", "CNAME", &geodns.GeoRecord{Default: "host.geo.test.", Type: "CNAME"})
	geo.SetRule("dotless.geo.test.", "CNAME", &geodns.GeoRecord{Default: "host.geo.test", Type: "CNAME"})
	geo.SetRule("mail.geo.test.", "CNAME", &geodns.GeoRecord{Default: "host.geo.test.", Type: "CNAME"})
	return geo
}

var geoChainCases = []struct {
	name  string
	qtype uint16
	want  string
}{
	// Controls.
	{"cdn.geo.test.", protocol.TypeA, "NOERROR | cdn.geo.test. A 192.0.2.50"},
	{"plain.geo.test.", protocol.TypeA, "NOERROR | plain.geo.test. CNAME host.geo.test. | host.geo.test. A 192.0.2.7"},
	{"steer.geo.test.", protocol.TypeCNAME, "NOERROR | steer.geo.test. CNAME cdn.geo.test."},
	{"mail.geo.test.", protocol.TypeMX, "NOERROR | mail.geo.test. MX 10 host.geo.test."},
	{"dotless.geo.test.", protocol.TypeCNAME, "NOERROR | dotless.geo.test. CNAME host.geo.test."},
	// F962: a rule applies at the end of an alias as it does when asked directly.
	{"www.geo.test.", protocol.TypeA, "NOERROR | www.geo.test. CNAME cdn.geo.test. | cdn.geo.test. A 192.0.2.50"},
	{"only.geo.test.", protocol.TypeA, "NOERROR | only.geo.test. CNAME ruleonly.geo.test. | ruleonly.geo.test. A 192.0.2.51"},
	{"only.geo.test.", protocol.TypeAAAA, "NOERROR | only.geo.test. CNAME ruleonly.geo.test."},
	{"x.w.geo.test.", protocol.TypeA, "NOERROR | x.w.geo.test. CNAME cdn.geo.test. | cdn.geo.test. A 192.0.2.50"},
	{"cdn.d.geo.test.", protocol.TypeA, "NOERROR | d.geo.test. DNAME geo.test. | cdn.d.geo.test. CNAME cdn.geo.test. | cdn.geo.test. A 192.0.2.50"},
	// F963: a CNAME rule answers every type the name has no data for.
	{"newalias.geo.test.", protocol.TypeA, "NOERROR | newalias.geo.test. CNAME host.geo.test. | host.geo.test. A 192.0.2.7"},
	{"dotless.geo.test.", protocol.TypeA, "NOERROR | dotless.geo.test. CNAME host.geo.test. | host.geo.test. A 192.0.2.7"},
	{"steer.geo.test.", protocol.TypeA, "NOERROR | steer.geo.test. CNAME cdn.geo.test. | cdn.geo.test. A 192.0.2.50"},
	{"tosteer.geo.test.", protocol.TypeA, "NOERROR | tosteer.geo.test. CNAME steer.geo.test. | steer.geo.test. CNAME cdn.geo.test. | cdn.geo.test. A 192.0.2.50"},
}

func TestGeoDNSThroughCNAME(t *testing.T) {
	h := newTestHandler()
	addZoneRecords(t, h, "geo.test.", geoChainRecords())
	h.security.GeoEngine = geoChainEngine()
	for _, tc := range geoChainCases {
		if got := geoAsk(t, h, tc.name, tc.qtype); got != tc.want {
			t.Errorf("%s %s\n EXPECTED %s\n ACTUAL   %s", tc.name, protocol.TypeString(tc.qtype), tc.want, got)
		}
	}
}

// The same inside a split-horizon view.
func TestGeoDNSThroughCNAMEInView(t *testing.T) {
	h := newTestHandler()
	addZoneRecords(t, h, "geo.test.", geoChainRecords())
	z := h.zones["geo.test."]
	sh, err := filter.NewSplitHorizon([]filter.ViewConfig{{Name: "all", MatchClients: []string{"any"}}})
	if err != nil {
		t.Fatal(err)
	}
	h2 := newTestHandler()
	h2.splitHorizon = sh
	h2.viewZones = map[string]map[string]*zone.Zone{"all": {"geo.test.": z}}
	h2.security.GeoEngine = geoChainEngine()
	for _, tc := range geoChainCases {
		if got := geoAsk(t, h2, tc.name, tc.qtype); got != tc.want {
			t.Errorf("%s %s\n EXPECTED %s\n ACTUAL   %s", tc.name, protocol.TypeString(tc.qtype), tc.want, got)
		}
	}
}

// In a signed zone the answer at the end of the alias is signed (F741).
func TestGeoDNSThroughCNAMESigned(t *testing.T) {
	h := newTestHandler()
	addZoneRecords(t, h, "geo.test.", geoChainRecords())
	h.zoneSigners = map[string]*dnssec.Signer{"geo.test.": dnssecRegSigner(t, "geo.test.")}
	h.security.GeoEngine = geoChainEngine()
	for _, name := range []string{"www.geo.test.", "newalias.geo.test."} {
		m := dnssecRegAsk(t, h, name, protocol.TypeA)
		if dnssecRegCount(m.Answers, protocol.TypeA) != 1 || !dnssecRegSigCovers(m.Answers, protocol.TypeA) || !dnssecRegSigCovers(m.Answers, protocol.TypeCNAME) {
			t.Errorf("%s: EXPECTED a signed CNAME and A, ACTUAL %v", name, m.Answers)
		}
	}
}

// DNS64 finds the A record of a rule through an alias.
func TestGeoDNSThroughCNAMEWithDNS64(t *testing.T) {
	h := newTestHandler()
	addZoneRecords(t, h, "geo.test.", geoChainRecords())
	h.security.GeoEngine = geoChainEngine()
	synth, err := dns64.NewSynthesizer("64:ff9b::", 96)
	if err != nil {
		t.Fatal(err)
	}
	h.security.DNS64Synth = synth
	for name, want := range map[string]string{"ruleonly.geo.test.": "c000:233", "only.geo.test.": "c000:233", "newalias.geo.test.": "c000:207"} {
		if got := geoAsk(t, h, name, protocol.TypeAAAA); !strings.Contains(got, "AAAA 64:ff9b::"+want) {
			t.Errorf("%s AAAA: EXPECTED 64:ff9b::%s, ACTUAL %s", name, want, got)
		}
	}
}
