package dns64

import (
	"testing"

	"github.com/nothingdns/nothingdns/internal/protocol"
)

func TestSynthesizeResponseCopiesFinalQuerySections_F907(t *testing.T) {
	s, err := NewSynthesizer("", 0)
	if err != nil {
		t.Fatal(err)
	}
	q := &protocol.Question{Name: mustName(t, "www.example."), QType: protocol.TypeAAAA, QClass: protocol.ClassIN}
	answer := scopedARecord(t, "www.example.", "192.0.2.10")

	control := s.SynthesizeResponse(q, &protocol.Message{Answers: []*protocol.ResourceRecord{answer}})
	if control == nil || len(control.Answers) != 1 || control.Answers[0].Type != protocol.TypeAAAA {
		t.Fatal("CONTROL FAILED: ordinary A answer was not synthesized")
	}
	t.Log("CONTROL OK: final-query A answer was synthesized")

	aResp := &protocol.Message{
		Answers: []*protocol.ResourceRecord{answer},
		Authorities: []*protocol.ResourceRecord{{
			Name: mustName(t, "example."), Type: protocol.TypeNS, Class: protocol.ClassIN, TTL: 300,
			Data: &protocol.RDataNS{NSDName: mustName(t, "ns.example.")},
		}},
		Additionals: []*protocol.ResourceRecord{
			scopedARecord(t, "ns.example.", "192.0.2.53"),
		},
	}
	aResp.Header.NSCount = 1
	aResp.Header.ARCount = 1
	got := s.SynthesizeResponse(q, aResp)
	if got == nil {
		t.Fatal("SynthesizeResponse returned nil")
	}
	if len(got.Authorities) != 1 || len(got.Additionals) != 1 || got.Header.NSCount != 1 || got.Header.ARCount != 1 {
		t.Log("EXPECTED: authorities=1 additionals=1 NSCount=1 ARCount=1")
		t.Logf("ACTUAL: authorities=%d additionals=%d NSCount=%d ARCount=%d",
			len(got.Authorities), len(got.Additionals), got.Header.NSCount, got.Header.ARCount)
		t.Fatal("PROBLEM CONFIRMED: DNS64 discarded final-query response sections")
	}
	t.Log("PROBLEM NOT REPRODUCED: DNS64 copied final-query response sections")
}

func TestSynthesizeResponseSectionBoundaries_F907(t *testing.T) {
	s, err := NewSynthesizer("", 0)
	if err != nil {
		t.Fatal(err)
	}
	q := &protocol.Question{Name: mustName(t, "www.example."), QType: protocol.TypeAAAA, QClass: protocol.ClassIN}
	authority := &protocol.ResourceRecord{
		Name: mustName(t, "example."), Type: protocol.TypeNS, Class: protocol.ClassIN, TTL: 300,
		Data: &protocol.RDataNS{NSDName: mustName(t, "ns.example.")},
	}
	additional := scopedARecord(t, "ns.example.", "192.0.2.53")
	aResp := &protocol.Message{
		Answers:     []*protocol.ResourceRecord{scopedARecord(t, "www.example.", "192.0.2.10")},
		Authorities: []*protocol.ResourceRecord{nil, authority},
		Additionals: []*protocol.ResourceRecord{additional, nil},
	}
	got := s.SynthesizeResponse(q, aResp)
	if got == nil || len(got.Authorities) != 1 || len(got.Additionals) != 1 {
		t.Fatalf("nil filtering produced authorities/additionals %d/%d, want 1/1", len(got.Authorities), len(got.Additionals))
	}
	if got.Header.NSCount != 1 || got.Header.ARCount != 1 {
		t.Fatalf("section counts = %d/%d, want 1/1", got.Header.NSCount, got.Header.ARCount)
	}
	if got.Authorities[0] == authority || got.Additionals[0] == additional {
		t.Fatal("synthesized response aliases final-query sections")
	}
	authority.TTL = 1
	additional.TTL = 2
	if got.Authorities[0].TTL != 300 || got.Additionals[0].TTL != 300 {
		t.Fatal("mutating final-query response changed the synthesized copy")
	}

	empty := s.SynthesizeResponse(q, &protocol.Message{Answers: []*protocol.ResourceRecord{
		scopedARecord(t, "www.example.", "192.0.2.11"),
	}})
	if empty == nil || len(empty.Authorities) != 0 || len(empty.Additionals) != 0 || empty.Header.NSCount != 0 || empty.Header.ARCount != 0 {
		t.Fatal("empty final-query sections produced non-empty synthesized sections")
	}
	t.Log("FIX VERIFIED: copied sections are independent, nil-safe, and count-consistent")
}
