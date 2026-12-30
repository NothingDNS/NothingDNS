package protocol

import (
	"bytes"
	"net"
	"testing"
)

func TestPresentationPreservesWireOctets(t *testing.T) {
	ip := net.ParseIP("::ffff:192.0.2.1")
	for _, rd := range []RData{
		&RDataAAAA{Address: [16]byte(ip)},
		&RDataAPL{},
		&RDataAPL{Items: []APLItem{{AddressFamily: 9, Prefix: 16, Address: []byte{1, 2}}}},
		&RDataAPL{Items: []APLItem{{AddressFamily: 2, Prefix: 128, Address: ip}}},
		&RDataIPSECKEY{GatewayType: 2, Gateway: ip},
		&RDataSVCB{Priority: 1, Params: []SvcParam{{Key: SvcParamKeyIPv6Hint, Value: ip}}},
		&RDataSVCB{Priority: 1, Params: []SvcParam{{Key: SvcParamKeyALPN, Value: []byte("\x03a b")}}},
		&RDataTXT{Strings: []string{"\\#abc"}},
		&RDataTXT{Strings: []string{"\u00a0abc"}},
		&RDataTXT{},
	} {
		wire := func(r RData) []byte {
			b := make([]byte, r.Len())
			n, err := r.Pack(b, 0)
			if err != nil {
				t.Fatal(err)
			}
			return b[:n]
		}
		text := rd.String()
		got := ParseRDataText(TypeString(rd.Type()), text)
		if got == nil || !bytes.Equal(wire(rd), wire(got)) {
			t.Errorf("%T lost wire data via %q", rd, text)
		}
	}
}

func TestNameCaseFoldingOnlyASCII(t *testing.T) {
	a, b := NewName([]string{"K"}, true), NewName([]string{"k"}, true)
	if a.Equal(b) || a.HasPrefixName(b) || a.HasSuffixName(b) || CompareNames(a, b) == 0 {
		t.Error("distinct DNS labels compared equal")
	}
}

func TestClearDSOBody(t *testing.T) {
	m := new(Message)
	m.Header.Flags.Opcode = OpcodeDSO
	m.RawBody = []byte{0, 1, 0, 0}
	m.Clear()
	if m.WireLength() != HeaderLen || m.Header.Flags.Opcode != OpcodeDSO {
		t.Error("Clear must keep only the DSO header")
	}
}

// Released versions served such a record, so refusing it would keep a server
// with one in a zone file from starting after an upgrade.
func TestIPSECKEYAlgorithmZeroWithKeyStillAccepted(t *testing.T) {
	if ParseRDataText("IPSECKEY", "10 0 0 . AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ==") == nil {
		t.Error("IPSECKEY with algorithm 0 and a key is refused")
	}
}
