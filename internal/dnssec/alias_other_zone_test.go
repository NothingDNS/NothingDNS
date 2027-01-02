package dnssec

import (
	"context"
	"testing"

	"github.com/nothingdns/nothingdns/internal/protocol"
)

// F1315, F1316: aliases that lead from one zone into another with a different
// security status.
func TestValidateResponse_AliasIntoOtherZone(t *testing.T) {
	for _, nsec3 := range []bool{false, true} {
		cfg := DefaultSignerConfig()
		cfg.NSEC3Enabled = nsec3
		soa := func(z string) *protocol.ResourceRecord {
			return p2d1RR(t, z, protocol.TypeSOA, "ns1."+z+" h.example.com. 1 3600 600 86400 300")
		}
		child := p2d1Sign(t, "sec.example.com.", cfg, soa("sec.example.com."),
			p2d1RR(t, "sec.example.com.", protocol.TypeNS, "ns1.sec.example.com."),
			p2d1RR(t, "www.sec.example.com.", protocol.TypeA, "192.0.2.20"))
		parent := p2d1Sign(t, "example.com.", cfg, soa("example.com."),
			p2d1RR(t, "example.com.", protocol.TypeNS, "ns1.example.com."),
			p2d1RR(t, "*.w.example.com.", protocol.TypeCNAME, "x.insecure.example.com."),
			p2d1RR(t, "sec.example.com.", protocol.TypeNS, "ns1.sec.example.com."), child.ds(t),
			p2d1RR(t, "insecure.example.com.", protocol.TypeNS, "ns1.insecure.example.com."))
		ta, err := DSFromDNSKEY("example.com.", parent.signer.GetKSKs()[0].DNSKEY, 2)
		if err != nil {
			t.Fatal(err)
		}
		store := NewTrustAnchorStore()
		store.AddAnchor(ta)

		alias := func(target string) []*protocol.ResourceRecord {
			return []*protocol.ResourceRecord{p2d1RR(t, "a.insecure.example.com.", protocol.TypeCNAME, target)}
		}
		wwwA := child.rrset("www.sec.example.com.", protocol.TypeA)
		forged := append([]*protocol.ResourceRecord{p2d1RR(t, "www.sec.example.com.", protocol.TypeA, "203.0.113.66")}, wwwA[1:]...)
		if wwwA[0].Type == protocol.TypeRRSIG {
			forged = []*protocol.ResourceRecord{p2d1RR(t, "www.sec.example.com.", protocol.TypeA, "203.0.113.66"), wwwA[0]}
		}
		stripped := []*protocol.ResourceRecord{p2d1RR(t, "www.sec.example.com.", protocol.TypeA, "192.0.2.20")}
		childDenial := p2e9Cat(child.rrset("sec.example.com.", protocol.TypeSOA), child.denial())

		var wild []*protocol.ResourceRecord
		for _, rr := range parent.rrset("*.w.example.com.", protocol.TypeCNAME) {
			c := rr.Copy()
			c.Name, _ = protocol.ParseName("q.w.example.com.")
			wild = append(wild, c)
		}
		const a, q = protocol.TypeA, "a.insecure.example.com."
		for _, tc := range []struct {
			name, q string
			m       *protocol.Message
			want    ValidationResult
			failDS  string
		}{
			{"unsigned alias, signed target", q, p2e9Msg(q, a, 0, p2e9Cat(alias("www.sec.example.com."), wwwA), nil), ValidationInsecure, ""},
			{"unsigned alias, forged target", q, p2e9Msg(q, a, 0, p2e9Cat(alias("www.sec.example.com."), forged), nil), ValidationBogus, ""},
			{"unsigned alias, stripped target", q, p2e9Msg(q, a, 0, p2e9Cat(alias("www.sec.example.com."), stripped), nil), ValidationBogus, ""},
			{"unsigned alias, target's status unknown", q, p2e9Msg(q, a, 0, p2e9Cat(alias("www.sec.example.com."), stripped), nil), ValidationInsecure, "sec.example.com."},
			{"unsigned alias, proven NXDOMAIN", q, p2e9Msg(q, a, 3, alias("nx.sec.example.com."), childDenial), ValidationInsecure, ""},
			{"unsigned alias, unproven NXDOMAIN", q, p2e9Msg(q, a, 3, alias("www.sec.example.com."), nil), ValidationBogus, ""},
			{"unsigned alias, NXDOMAIN, status unknown", q, p2e9Msg(q, a, 3, alias("nx.sec.example.com."), nil), ValidationInsecure, "sec.example.com."},
			{"unsigned alias, unsigned target", q, p2e9Msg(q, a, 0, p2e9Cat(alias("b.insecure.example.com."),
				[]*protocol.ResourceRecord{p2d1RR(t, "b.insecure.example.com.", a, "192.0.2.3")}), nil), ValidationInsecure, ""},
			{"plain unsigned answer", q, p2e9Msg(q, a, 0, []*protocol.ResourceRecord{p2d1RR(t, q, a, "192.0.2.3")}, nil), ValidationInsecure, ""},
			{"signed wildcard alias, unsigned zone without data", "q.w.example.com.", p2e9Msg("q.w.example.com.", a, 0, wild,
				append(parent.denial(), soa("insecure.example.com."))), ValidationInsecure, ""},
		} {
			vcfg := DefaultValidatorConfig()
			v := NewValidator(vcfg, store, &p2d1Resolver{zones: []*p2d1Zone{parent, child}, failDS: tc.failDS})
			for i := 0; i < 2; i++ { // the second run meets the cached Insecure status
				if got, err := v.ValidateResponse(context.Background(), tc.m, tc.q); got != tc.want {
					t.Errorf("nsec3=%v %s (run %d): got %v (err %v), want %v", nsec3, tc.name, i, got, err, tc.want)
				}
			}
		}
	}
}

// aliasFailResolver answers like a forwarder that cannot resolve the target of
// the alias at broken.example.com.: SERVFAIL for every type but CNAME.
type aliasFailResolver struct {
	p2d1Resolver
	strip bool
}

func (r *aliasFailResolver) Query(ctx context.Context, name string, qtype uint16) (*protocol.Message, error) {
	if sameDNSName(name, "broken.example.com.") {
		if qtype == protocol.TypeCNAME {
			rrs := r.zones[0].rrset(name, qtype)
			if r.strip {
				var bare []*protocol.ResourceRecord
				for _, rr := range rrs {
					if rr.Type == qtype {
						bare = append(bare, rr)
					}
				}
				rrs = bare
			}
			return p2d1Msg(name, qtype, rrs, nil), nil
		}
		m := p2d1Msg(name, qtype, nil, nil)
		m.Header.Flags.RCODE = protocol.RcodeServerFailure
		return m, nil
	}
	return r.p2d1Resolver.Query(ctx, name, qtype)
}

// F1318: names below an alias stay valid when the alias's target fails.
func TestValidateResponse_NameBelowBrokenAlias(t *testing.T) {
	cfg := DefaultSignerConfig()
	parent := p2d1Sign(t, "example.com.", cfg,
		p2d1RR(t, "example.com.", protocol.TypeSOA, "ns1.example.com. h.example.com. 1 3600 600 86400 300"),
		p2d1RR(t, "example.com.", protocol.TypeNS, "ns1.example.com."),
		p2d1RR(t, "broken.example.com.", protocol.TypeCNAME, "gone.invalid."),
		p2d1RR(t, "a.broken.example.com.", protocol.TypeA, "192.0.2.1"))
	ta, err := DSFromDNSKEY("example.com.", parent.signer.GetKSKs()[0].DNSKEY, 2)
	if err != nil {
		t.Fatal(err)
	}
	store := NewTrustAnchorStore()
	store.AddAnchor(ta)
	const q = "a.broken.example.com."
	for strip, want := range map[bool]ValidationResult{false: ValidationSecure, true: ValidationBogus} {
		v := NewValidator(DefaultValidatorConfig(), store, &aliasFailResolver{p2d1Resolver{zones: []*p2d1Zone{parent}}, strip})
		if got, err := v.ValidateResponse(context.Background(), p2d1Msg(q, protocol.TypeA, parent.rrset(q, protocol.TypeA), nil), q); got != want {
			t.Errorf("alias signature stripped %v: got %v (%v), want %v", strip, got, err, want)
		}
	}
}
