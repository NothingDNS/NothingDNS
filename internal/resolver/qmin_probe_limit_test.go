package resolver

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/nothingdns/nothingdns/internal/protocol"
)

// probeNet serves one signed-free zone, zone.test., with a single deep name
// whose ancestors are empty non-terminals. Names in fail get SERVFAIL for an
// NS query, as some servers do for a name that is no zone cut.
type probeNet struct {
	mu     sync.Mutex
	deep   string
	fail   map[string]bool
	probes int // queries for a name above deep, in zone.test.
}

func (f *probeNet) QueryContext(_ context.Context, msg *protocol.Message, addr string) (*protocol.Message, error) {
	q := msg.Questions[0]
	qn := strings.ToLower(q.Name.String())
	r := &protocol.Message{Header: protocol.Header{ID: msg.Header.ID, Flags: protocol.Flags{QR: true, AA: true}}, Questions: []*protocol.Question{q}}
	if addr == "1.1.1.1:53" {
		if qn == "test." {
			r.Authorities = append(r.Authorities, p2eSOA("."))
			return r, nil
		}
		r.Header.Flags.AA = false
		r.Authorities = append(r.Authorities, p2eRR("zone.test.", protocol.TypeNS, &protocol.RDataNS{NSDName: p2eN("ns.zone.test.")}))
		r.Additionals = append(r.Additionals, p2eRR("ns.zone.test.", protocol.TypeA, &protocol.RDataA{Address: [4]byte{2, 2, 2, 2}}))
		return r, nil
	}
	f.mu.Lock()
	if qn != f.deep {
		f.probes++
	}
	f.mu.Unlock()
	switch {
	case f.fail[qn] && q.QType == protocol.TypeNS:
		r.Header.Flags.AA, r.Header.Flags.RCODE = false, protocol.RcodeServerFailure
	case qn == f.deep && q.QType == protocol.TypeA:
		r.Answers = append(r.Answers, p2eRR(qn, protocol.TypeA, &protocol.RDataA{Address: [4]byte{7, 7, 7, 7}}))
	case strings.HasSuffix(f.deep, qn):
		r.Authorities = append(r.Authorities, p2eSOA("zone.test."))
	default:
		r.Header.Flags.RCODE = protocol.RcodeNameError
		r.Authorities = append(r.Authorities, p2eSOA("zone.test."))
	}
	return r, nil
}

// F1319: query name minimisation must not use up the delegation limit. An IPv6
// reverse name has 34 labels; the default limit is 10 (RFC 9156 §2.3: at most
// 10 minimised queries, then the full name).
func TestResolve_MinimisationOfLongNames(t *testing.T) {
	deep := strings.Repeat("1.", 32) + "zone.test."
	net := &probeNet{deep: deep}
	r := NewResolver(Config{MaxDepth: 10, MaxCNAMEDepth: 16, QnameMinimization: true}, nil, net)
	r.hints = []RootHint{{Name: "a.root.", IPv4: []string{"1.1.1.1"}}}
	m, err := r.Resolve(context.Background(), deep, protocol.TypeA)
	if err != nil || m.Header.Flags.RCODE != 0 || len(m.Answers) != 1 {
		t.Errorf("34-label name: %v %v, want its A record", m, err)
	}
	if net.probes > 10 {
		t.Errorf("%d minimised queries, want at most 10", net.probes)
	}
}

// F1320: a server that fails a minimised query is asked for the full name
// before it is given up (RFC 9156 §3).
func TestResolve_MinimisedQueryFails(t *testing.T) {
	net := &probeNet{deep: "www.b.c.zone.test.", fail: map[string]bool{"c.zone.test.": true}}
	r := NewResolver(Config{MaxDepth: 10, MaxCNAMEDepth: 16, QnameMinimization: true}, nil, net)
	r.hints = []RootHint{{Name: "a.root.", IPv4: []string{"1.1.1.1"}}}
	m, err := r.Resolve(context.Background(), net.deep, protocol.TypeA)
	if err != nil || m.Header.Flags.RCODE != 0 || len(m.Answers) != 1 {
		t.Errorf("name below a failing probe: %v %v, want its A record", m, err)
	}
}
