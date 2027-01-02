package cache

import (
	"testing"

	"github.com/nothingdns/nothingdns/internal/protocol"
)

// F1313: an NSEC whose next name lies below the query name shows that the name
// exists as an empty non-terminal (RFC 4592 §2.2.2): NODATA, never NXDOMAIN.
func TestNSECCacheEmptyNonTerminal(t *testing.T) {
	nc := zoneCutNSECFixture(t, "b.example.com.", "www.c.example.com.", plainBitmap)
	for _, tc := range []struct {
		name  string
		rcode uint8
	}{
		{"c.example.com.", protocol.RcodeSuccess},
		{"C.Example.com.", protocol.RcodeSuccess},
		{"bb.example.com.", protocol.RcodeNameError},
		{"a.c.example.com.", protocol.RcodeNameError}, // below it, "*.c" is covered as well
	} {
		m := nc.Lookup(tc.name, protocol.TypeA)
		if m == nil {
			t.Errorf("%s: no answer from the cached proof", tc.name)
			continue
		}
		if m.Header.Flags.RCODE != tc.rcode {
			t.Errorf("%s: rcode %d, want %d", tc.name, m.Header.Flags.RCODE, tc.rcode)
		}
	}
}

// F1317: a DS RRset belongs to the parent zone (RFC 4035 §3.1.4.1), so the NSEC
// at a zone's own apex never proves that the zone has no DS.
func TestNSECCacheApexNSECDoesNotDenyDS(t *testing.T) {
	nc := zoneCutNSECFixture(t, "b.example.com.", "c.example.com.", plainBitmap)
	if m := nc.Lookup("example.com.", protocol.TypeDS); m != nil {
		t.Errorf("DS of example.com. denied by its own apex NSEC: %v", m)
	}
	if m := nc.Lookup("example.com.", protocol.TypeMX); m == nil || m.Header.Flags.RCODE != protocol.RcodeSuccess {
		t.Errorf("control: MX at the apex: %v, want NODATA", m)
	}
	if m := nc.Lookup("b.example.com.", protocol.TypeDS); m == nil || m.Header.Flags.RCODE != protocol.RcodeSuccess {
		t.Errorf("control: DS below the apex: %v, want NODATA", m)
	}
}

// F1315: an NXDOMAIN reached through an alias also carries denial records of
// the alias's zone. They must not be used for the zone of the SOA.
func TestNSECCacheIgnoresOtherZonesNSEC(t *testing.T) {
	soa := func(z string) *protocol.ResourceRecord {
		return &protocol.ResourceRecord{Name: mustName(z), Type: protocol.TypeSOA, Class: protocol.ClassIN, TTL: 300,
			Data: &protocol.RDataSOA{MName: mustName("ns." + z), RName: mustName("h." + z), Minimum: 300}}
	}
	nsec := func(owner, next, signer string, bitmap []uint16) []*protocol.ResourceRecord {
		return []*protocol.ResourceRecord{
			{Name: mustName(owner), Type: protocol.TypeNSEC, Class: protocol.ClassIN, TTL: 300,
				Data: &protocol.RDataNSEC{NextDomain: mustName(next), TypeBitMap: bitmap}},
			{Name: mustName(owner), Type: protocol.TypeRRSIG, Class: protocol.ClassIN, TTL: 300,
				Data: &protocol.RDataRRSIG{TypeCovered: protocol.TypeNSEC, SignerName: mustName(signer)}},
		}
	}
	for _, tc := range []struct{ name, owner, next, signer string }{
		{"other zone's last NSEC", "z.alias.test.", "alias.test.", "alias.test."},
		{"parent's NSEC at the cut", "sec.test.", "zz.test.", "test."},
	} {
		nc := NewNSECCache(100)
		auth := append(nsec(tc.owner, tc.next, tc.signer, delegationBitmap), soa("sec.test."))
		auth = append(auth, nsec("sec.test.", "b.sec.test.", "sec.test.", apexBitmap)...)
		if tc.owner == "sec.test." { // one NSEC per owner: only the parent's
			auth = auth[:3]
		}
		nc.AddFromResponse(&protocol.Message{
			Header: protocol.Header{Flags: protocol.NewResponseFlags(protocol.RcodeNameError)}, Authorities: auth}, true)
		if m := nc.Lookup("www.sec.test.", protocol.TypeA); m != nil {
			t.Errorf("%s: www.sec.test. denied by it", tc.name)
		}
	}
}
