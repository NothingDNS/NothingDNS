package resolver

import (
	"context"
	"strings"
	"testing"

	"github.com/nothingdns/nothingdns/internal/protocol"
)

// wildcardAliasNet adds *.w.src.test. CNAME <target> to p2eNet: the reply is
// signed with the wildcard's label count and carries the NSEC that proves the
// query name itself does not exist.
type wildcardAliasNet struct{ p2eNet }

func (f *wildcardAliasNet) QueryContext(ctx context.Context, msg *protocol.Message, addr string) (*protocol.Message, error) {
	q := msg.Questions[0]
	qn := strings.ToLower(q.Name.String())
	if addr != "2.2.2.2:53" || !strings.HasSuffix(qn, ".w.src.test.") {
		return f.p2eNet.QueryContext(ctx, msg, addr)
	}
	sig := p2eSig(qn, protocol.TypeCNAME, "src.test.")
	sig.Data.(*protocol.RDataRRSIG).Labels = 3
	return &protocol.Message{Header: protocol.Header{ID: msg.Header.ID, Flags: protocol.Flags{QR: true, AA: true}},
		Questions: []*protocol.Question{q},
		Answers: []*protocol.ResourceRecord{
			p2eRR(qn, protocol.TypeCNAME, &protocol.RDataCNAME{CName: p2eN(strings.Replace(qn, ".w.src.test.", ".tgt.test.", 1))}), sig},
		Authorities: []*protocol.ResourceRecord{
			p2eRR("src.test.", protocol.TypeNS, &protocol.RDataNS{NSDName: p2eN("ns.src.test.")}),
			p2eRR("*.w.src.test.", protocol.TypeNSEC, &protocol.RDataNSEC{NextDomain: p2eN("src.test."), TypeBitMap: []uint16{protocol.TypeCNAME}}),
			p2eSig("*.w.src.test.", protocol.TypeNSEC, "src.test.")}}, nil
}

// F1315: the proof that came with a wildcard alias stays in the answer when
// the alias is followed; without it a validator must reject the alias
// (RFC 4035 §3.1.3.3, §5.3.4).
func TestResolve_KeepsWildcardAliasProof(t *testing.T) {
	for _, cached := range []bool{false, true} {
		r := NewResolver(Config{MaxDepth: 10, MaxCNAMEDepth: 16}, Newp2eMemCache(), &wildcardAliasNet{})
		r.hints = []RootHint{{Name: "a.root.", IPv4: []string{"1.1.1.1"}}}
		for _, tc := range []struct {
			name  string
			rcode uint8
			proof bool
		}{{"ok.w.src.test.", 0, true}, {"nodata.w.src.test.", 0, true}, {"nx.w.src.test.", 3, true}, {"c-ok.src.test.", 0, false}} {
			m, err := r.Resolve(context.Background(), tc.name, protocol.TypeA)
			if err == nil && cached {
				m, err = r.Resolve(context.Background(), tc.name, protocol.TypeA)
			}
			if err != nil {
				t.Fatal(tc.name, err)
			}
			if m.Header.Flags.RCODE != tc.rcode {
				t.Errorf("%s: rcode %d, want %d", tc.name, m.Header.Flags.RCODE, tc.rcode)
			}
			got := p2eHas(m.Authorities, "*.w.src.test.", protocol.TypeNSEC, 0) &&
				p2eHas(m.Authorities, "*.w.src.test.", protocol.TypeRRSIG, protocol.TypeNSEC)
			if got != tc.proof {
				t.Errorf("%s (cached %v): wildcard proof present = %v, want %v", tc.name, cached, got, tc.proof)
			}
			if p2eHas(m.Authorities, "src.test.", protocol.TypeNS, 0) {
				t.Errorf("%s: the alias zone's NS set was copied as well", tc.name)
			}
		}
	}
}

// F1314: only a CNAME query ends at a CNAME (RFC 1034 §3.6.2); a DNAME query
// follows it like any other type.
func TestResolve_DNAMEQueryFollowsAlias(t *testing.T) {
	r := NewResolver(Config{MaxDepth: 10, MaxCNAMEDepth: 16}, Newp2eMemCache(), &p2eNet{})
	r.hints = []RootHint{{Name: "a.root.", IPv4: []string{"1.1.1.1"}}}
	for name, rcode := range map[string]uint8{"c-nx.src.test.": 3, "c-nodata.src.test.": 0, "nx.d.src.test.": 3} {
		m, err := r.Resolve(context.Background(), name, protocol.TypeDNAME)
		if err != nil {
			t.Fatal(name, err)
		}
		if m.Header.Flags.RCODE != rcode || !p2eHas(m.Authorities, "tgt.test.", protocol.TypeSOA, 0) {
			t.Errorf("%s DNAME: rcode %d, want %d with the target's SOA", name, m.Header.Flags.RCODE, rcode)
		}
	}
	m, err := r.Resolve(context.Background(), "c-nx.src.test.", protocol.TypeCNAME)
	if err != nil || m.Header.Flags.RCODE != 0 || len(m.Answers) != 2 {
		t.Errorf("CNAME query must end at the CNAME: %v %v", m, err)
	}
}

// F1318: a query of the validator ends at the alias, also when the alias's
// target cannot be resolved, and with a warm cache.
func TestResolveAtName_EndsAtAlias(t *testing.T) {
	r := NewResolver(Config{MaxDepth: 10, MaxCNAMEDepth: 16}, Newp2eMemCache(), &p2eNet{})
	r.hints = []RootHint{{Name: "a.root.", IPv4: []string{"1.1.1.1"}}}
	for _, name := range []string{"loop1.src.test.", "c-sf.src.test.", "c-ok.src.test.", "x.d.src.test."} {
		for i := 0; i < 2; i++ {
			m, err := r.ResolveAtName(context.Background(), name, protocol.TypeDS)
			if err != nil {
				t.Fatal(name, err)
			}
			if m.Header.Flags.RCODE != 0 || !p2eHas(m.Answers, name, protocol.TypeCNAME, 0) || len(m.Authorities) != 0 {
				t.Errorf("%s (run %d): %v, want the alias alone", name, i, m)
			}
		}
	}
	if m, err := r.Resolve(context.Background(), "loop1.src.test.", protocol.TypeDS); err != nil || m.Header.Flags.RCODE != protocol.RcodeServerFailure {
		t.Errorf("client query for a loop: %v %v, want SERVFAIL", m, err)
	}
}
