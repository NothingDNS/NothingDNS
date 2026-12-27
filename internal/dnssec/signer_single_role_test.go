package dnssec

import (
	"testing"

	"github.com/nothingdns/nothingdns/internal/protocol"
)

// A zone with keys of one role only is signed completely with them (F973).
func TestSignZoneWithOneKeyRole(t *testing.T) {
	apex, err := protocol.ParseName("example.com.")
	if err != nil {
		t.Fatal(err)
	}
	for _, ksk := range []bool{true, false} {
		s := NewSigner("example.com.", DefaultSignerConfig())
		key, err := s.GenerateKeyPair(protocol.AlgorithmECDSAP256SHA256, ksk)
		if err != nil {
			t.Fatal(err)
		}
		out, err := s.SignZone([]*protocol.ResourceRecord{{Name: apex, Type: protocol.TypeA, Class: protocol.ClassIN, TTL: 60, Data: &protocol.RDataA{Address: [4]byte{192, 0, 2, 1}}}})
		if err != nil {
			t.Errorf("KSK=%v: %v", ksk, err)
			continue
		}
		signed := map[uint16]bool{}
		for _, rr := range out {
			if sig, ok := rr.Data.(*protocol.RDataRRSIG); ok && sig.KeyTag == key.KeyTag {
				signed[sig.TypeCovered] = true
			}
		}
		if !signed[protocol.TypeDNSKEY] || !signed[protocol.TypeA] {
			t.Errorf("KSK=%v: signed types %v, want DNSKEY and A", ksk, signed)
		}
	}
}
