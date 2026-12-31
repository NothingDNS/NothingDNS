package protocol

import (
	"bytes"
	"testing"
)

func TestLOCValueBoundaries(t *testing.T) {
	for _, text := range []string{"1 N 1 E 0 90000001m", "1 N 1 E -100000.001m", "1 0 59.9991 N 1 E 0"} {
		if ParseRDataText("LOC", text) != nil {
			t.Errorf("accepted %q", text)
		}
	}
	for text, want := range map[string]byte{"1.45": 0x12, "1.50": 0x22, "9.99": 0x13, "90000000": 0x99} {
		if got, ok := parseLOCPrecision(text); !ok || got != want {
			t.Errorf("%s = %x, want %x", text, got, want)
		}
	}
}

// Records from other servers are sent on, and their signatures checked, with
// the RDATA octets they arrived with, even where the RFC forbids the value:
// an error in Pack loses the whole response, and a changed octet the signature.
func TestReceivedAddressRDataStaysUnchanged(t *testing.T) {
	loc := func(size byte, lat, lon uint32) []byte {
		b := []byte{0, size, 0x16, 0x13, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x98, 0x96, 0x80}
		PutUint32(b[4:], lat)
		PutUint32(b[8:], lon)
		return b
	}
	for name, tc := range map[string]struct {
		rd   RData
		wire []byte
	}{
		"LOC size":        {&RDataLOC{}, loc(0xff, 1<<31, 1<<31)},
		"LOC coordinates": {&RDataLOC{}, loc(0x12, 0, 0)},
		"APL zeros":       {&RDataAPL{}, []byte{0, 1, 24, 4, 192, 0, 2, 0}},
	} {
		if _, err := tc.rd.Unpack(tc.wire, 0, uint16(len(tc.wire))); err != nil {
			t.Fatalf("%s: unpack: %v", name, err)
		}
		buf := make([]byte, tc.rd.Len())
		if n, err := tc.rd.Pack(buf, 0); err != nil || !bytes.Equal(buf[:n], tc.wire) {
			t.Errorf("%s: packed %x, %v; want %x", name, buf[:n], err, tc.wire)
		}
	}
}

func TestAPLMappedIPv4StaysAccepted(t *testing.T) {
	if rd := ParseRDataText("APL", "1:::ffff:192.0.2.0/24"); rd == nil || rd.String() != "1:192.0.2.0/24" {
		t.Errorf("APL %v", rd)
	}
}

func TestHINFOPresentationLayout(t *testing.T) {
	rd := ParseRDataText("HINFO", "cpu\\ name\r\nos")
	if rd == nil || rd.(*RDataHINFO).CPU != "cpu name" {
		t.Fatalf("HINFO %v", rd)
	}
}
