package main

import (
	"testing"

	"github.com/nothingdns/nothingdns/internal/dns64"
	"github.com/nothingdns/nothingdns/internal/filter"
	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/zone"
)

// An alias in a zone outside the client's view leads to the address the client
// gets when it asks for the target itself. The target was looked up outside the
// view (F968).
func TestAliasOutsideViewWithTargetInView(t *testing.T) {
	soa := func(o string) zone.Record {
		return zone.Record{Name: o, Type: "SOA", TTL: 300, RData: "ns1." + o + " h." + o + " 1 3600 600 604800 300"}
	}
	rec := func(name, typ, data string) zone.Record {
		return zone.Record{Name: name, Type: typ, TTL: 300, RData: data}
	}
	corp := func(addr, hop string) []zone.Record {
		return []zone.Record{soa("corp.test."), rec("host.corp.test.", "A", addr), rec("hop.corp.test.", "CNAME", hop)}
	}
	inside := newTestHandler()
	addZoneRecords(t, inside, "corp.test.", corp("10.0.0.4", "host.corp.test."))
	h := newTestHandler()
	addZoneRecords(t, h, "corp.test.", corp("203.0.113.4", "www.pub.test."))
	addZoneRecords(t, h, "pub.test.", []zone.Record{
		soa("pub.test."),
		rec("www.pub.test.", "A", "203.0.113.9"),
		rec("own.pub.test.", "CNAME", "www.pub.test."),
		rec("plain.pub.test.", "CNAME", "host.corp.test."),
		rec("two.pub.test.", "CNAME", "plain.pub.test."),
		rec("hop.pub.test.", "CNAME", "hop.corp.test."),
		rec("*.w.pub.test.", "CNAME", "host.corp.test."),
		rec("d.pub.test.", "DNAME", "corp.test."),
	})
	sh, err := filter.NewSplitHorizon([]filter.ViewConfig{{Name: "in", MatchClients: []string{"192.0.2.0/24"}}})
	if err != nil {
		t.Fatal(err)
	}
	h.splitHorizon = sh
	h.viewZones = map[string]map[string]*zone.Zone{"in": inside.zones}

	const host = "host.corp.test. A 10.0.0.4"
	for _, q := range []struct{ name, want string }{
		{"host.corp.test.", host}, // control
		{"hop.corp.test.", "hop.corp.test. CNAME host.corp.test. | " + host},                 // control
		{"own.pub.test.", "own.pub.test. CNAME www.pub.test. | www.pub.test. A 203.0.113.9"}, // control
		{"plain.pub.test.", "plain.pub.test. CNAME host.corp.test. | " + host},
		{"two.pub.test.", "two.pub.test. CNAME plain.pub.test. | plain.pub.test. CNAME host.corp.test. | " + host},
		{"hop.pub.test.", "hop.pub.test. CNAME hop.corp.test. | hop.corp.test. CNAME host.corp.test. | " + host},
		{"x.w.pub.test.", "x.w.pub.test. CNAME host.corp.test. | " + host},
		{"host.d.pub.test.", "d.pub.test. DNAME corp.test. | host.d.pub.test. CNAME host.corp.test. | " + host},
	} {
		if got := geoAsk(t, h, q.name, protocol.TypeA); got != "NOERROR | "+q.want {
			t.Errorf("%s A\n EXPECTED NOERROR | %s\n ACTUAL   %s", q.name, q.want, got)
		}
		// A client outside the view, after the one inside it.
		w := newCaptureWriter("198.51.100.7", "udp")
		h.ServeDNS(w, newTestQuery(t, q.name, protocol.TypeA))
		if n := len(w.msg.Answers); n == 0 || w.msg.Answers[n-1].Data.String()[:10] != "203.0.113." {
			t.Errorf("%s A outside the view: %v", q.name, w.msg.Answers)
		}
	}

	synth, err := dns64.NewSynthesizer("64:ff9b::", 96)
	if err != nil {
		t.Fatal(err)
	}
	h.security.DNS64Synth = synth
	for _, name := range []string{"plain.pub.test.", "x.w.pub.test."} {
		want := "NOERROR | " + name + " CNAME host.corp.test. | host.corp.test. AAAA 64:ff9b::a00:4"
		if got := geoAsk(t, h, name, protocol.TypeAAAA); got != want {
			t.Errorf("%s AAAA with DNS64\n EXPECTED %s\n ACTUAL   %s", name, want, got)
		}
	}
}

// DS at a zone's apex is the parent's data (RFC 4035 §3.1.4.1), also when only
// the child is in the view. The child answered that there is none (F972).
func TestDSOfViewZoneWithParentOutsideView(t *testing.T) {
	const parent = `$ORIGIN corp.test.
$TTL 300
@ SOA ns1 h 1 3600 600 604800 300
@ NS ns1
ns1 A 192.0.2.1
sub NS ns1
sub DS 12345 13 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
`
	child := func(origin string) *zone.Zone {
		return loadTestZoneFile(t, origin, "$ORIGIN "+origin+"\n$TTL 300\n@ SOA ns1 h 1 3600 600 604800 300\n@ NS ns1\nns1 A 192.0.2.1\n")
	}
	corp := loadTestZoneFile(t, "corp.test.", parent)
	sh, err := filter.NewSplitHorizon([]filter.ViewConfig{{Name: "all", MatchClients: []string{"any"}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name         string
		view, global []*zone.Zone
		qname        string
		ds           int
		soa          string // of a denial
	}{
		{"both in the view (control)", []*zone.Zone{corp, child("sub.corp.test.")}, nil, "sub.corp.test.", 1, ""},
		{"parent outside", []*zone.Zone{child("sub.corp.test.")}, []*zone.Zone{corp}, "sub.corp.test.", 1, ""},
		{"child in both places, parent outside", []*zone.Zone{child("sub.corp.test.")}, []*zone.Zone{corp, child("sub.corp.test.")}, "sub.corp.test.", 1, ""},
		{"no parent (control)", []*zone.Zone{child("alone.test.")}, []*zone.Zone{corp, child("alone.test.")}, "alone.test.", 0, "alone.test."},
	} {
		h := newTestHandler()
		for _, z := range c.global {
			h.zones[z.Origin] = z
		}
		h.RebuildZoneTree()
		h.splitHorizon = sh
		h.viewZones = map[string]map[string]*zone.Zone{"all": {}}
		for _, z := range c.view {
			h.viewZones["all"][z.Origin] = z
		}
		m := dnssecRegAsk(t, h, c.qname, protocol.TypeDS)
		if n := dnssecRegCount(m.Answers, protocol.TypeDS); n != c.ds || !m.Header.Flags.AA {
			t.Errorf("%s: DS records\n EXPECTED %d\n ACTUAL   %d (AA=%v, authority %v)", c.name, c.ds, n, m.Header.Flags.AA, m.Authorities)
		}
		if c.soa != "" && (len(m.Authorities) == 0 || m.Authorities[0].Name.String() != c.soa) {
			t.Errorf("%s: authority %v, want the SOA of %s", c.name, m.Authorities, c.soa)
		}
		// Other types stay with the child in the view.
		if m := dnssecRegAsk(t, h, c.qname, protocol.TypeSOA); len(m.Answers) == 0 || m.Answers[0].Name.String() != c.qname {
			t.Errorf("%s: SOA answer %v", c.name, m.Answers)
		}
	}
}
