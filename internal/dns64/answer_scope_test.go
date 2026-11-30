package dns64

import (
	"net"
	"testing"

	"github.com/nothingdns/nothingdns/internal/protocol"
)

func scopedARecord(t *testing.T, owner, address string) *protocol.ResourceRecord {
	t.Helper()
	var addr [4]byte
	copy(addr[:], net.ParseIP(address).To4())
	return &protocol.ResourceRecord{
		Name:  mustName(t, owner),
		Type:  protocol.TypeA,
		Class: protocol.ClassIN,
		TTL:   300,
		Data:  &protocol.RDataA{Address: addr},
	}
}

func TestSynthesizeResponseRejectsOffChainAnswers_F905(t *testing.T) {
	s, err := NewSynthesizer("", 0)
	if err != nil {
		t.Fatal(err)
	}
	q := &protocol.Question{Name: mustName(t, "wanted.example."), QType: protocol.TypeAAAA, QClass: protocol.ClassIN}

	control := s.SynthesizeResponse(q, &protocol.Message{Answers: []*protocol.ResourceRecord{
		scopedARecord(t, "wanted.example.", "192.0.2.1"),
	}})
	if control == nil || len(control.Answers) != 1 || control.Answers[0].Name.String() != "wanted.example." {
		t.Fatal("CONTROL FAILED: queried-name A record was not synthesized")
	}
	t.Log("CONTROL OK: an A record on the queried name was synthesized")

	got := s.SynthesizeResponse(q, &protocol.Message{Answers: []*protocol.ResourceRecord{
		scopedARecord(t, "wanted.example.", "192.0.2.1"),
		scopedARecord(t, "poison.attacker.test.", "198.51.100.7"),
	}})
	if got == nil {
		t.Fatal("SynthesizeResponse returned nil")
	}
	var owners []string
	for _, rr := range got.Answers {
		if rr != nil && rr.Type == protocol.TypeAAAA && rr.Name != nil {
			owners = append(owners, rr.Name.String())
		}
	}
	if len(owners) != 1 || owners[0] != "wanted.example." {
		t.Log("EXPECTED: [wanted.example.]")
		t.Logf("ACTUAL: %v", owners)
		t.Fatal("PROBLEM CONFIRMED: DNS64 synthesized an off-chain answer")
	}
	t.Log("PROBLEM NOT REPRODUCED: DNS64 kept synthesis on the query chain")
}

func TestSynthesizeResponseAnswerScopeBoundaries_F905(t *testing.T) {
	s, err := NewSynthesizer("", 0)
	if err != nil {
		t.Fatal(err)
	}
	q := &protocol.Question{Name: mustName(t, "WWW.Example."), QType: protocol.TypeAAAA, QClass: protocol.ClassIN}
	cname := &protocol.ResourceRecord{
		Name: mustName(t, "www.example."), Type: protocol.TypeCNAME, Class: protocol.ClassIN, TTL: 300,
		Data: &protocol.RDataCNAME{CName: mustName(t, "target.example.net.")},
	}
	// Put the terminal A before its CNAME to verify chain discovery does not
	// depend on answer order. The unrelated CNAME and its A must both vanish.
	got := s.SynthesizeResponse(q, &protocol.Message{Answers: []*protocol.ResourceRecord{
		scopedARecord(t, "target.example.net.", "192.0.2.8"),
		scopedARecord(t, "poison.attacker.test.", "198.51.100.8"),
		cname,
		{
			Name: mustName(t, "unrelated.example."), Type: protocol.TypeCNAME, Class: protocol.ClassIN, TTL: 300,
			Data: &protocol.RDataCNAME{CName: mustName(t, "poison.attacker.test.")},
		},
	}})
	if got == nil {
		t.Fatal("SynthesizeResponse returned nil")
	}
	var cnameCount, aaaaCount int
	for _, rr := range got.Answers {
		switch rr.Type {
		case protocol.TypeCNAME:
			cnameCount++
			if rr.Name.String() != "www.example." {
				t.Fatalf("off-chain CNAME kept: %s", rr.Name.String())
			}
		case protocol.TypeAAAA:
			aaaaCount++
			if rr.Name.String() != "target.example.net." {
				t.Fatalf("off-chain AAAA synthesized: %s", rr.Name.String())
			}
		}
	}
	if cnameCount != 1 || aaaaCount != 1 {
		t.Fatalf("CNAME/AAAA counts = %d/%d, want 1/1", cnameCount, aaaaCount)
	}

	dname := &protocol.ResourceRecord{
		Name: mustName(t, "example."), Type: protocol.TypeDNAME, Class: protocol.ClassIN, TTL: 300,
		Data: &protocol.RDataDNAME{DName: mustName(t, "example.net.")},
	}
	synthCNAME := &protocol.ResourceRecord{
		Name: mustName(t, "www.example."), Type: protocol.TypeCNAME, Class: protocol.ClassIN, TTL: 300,
		Data: &protocol.RDataCNAME{CName: mustName(t, "www.example.net.")},
	}
	dnameOut := s.SynthesizeResponse(q, &protocol.Message{Answers: []*protocol.ResourceRecord{
		dname, synthCNAME, scopedARecord(t, "www.example.net.", "192.0.2.9"),
	}})
	if dnameOut == nil || len(dnameOut.Answers) != 3 {
		t.Fatalf("DNAME chain answers = %v, want DNAME+CNAME+AAAA", dnameOut)
	}
	t.Log("FIX VERIFIED: CNAME/DNAME chains stay intact while off-chain records are rejected")
}
