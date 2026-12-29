package protocol

import "testing"

// Padding changes the message, so a response that already carries a TSIG
// record, which must stay last and covers all of it (RFC 8945 §5.1), is left
// alone (F1041).
func TestPadResponseToLeavesSignedResponsesAlone(t *testing.T) {
	newMsg := func() *Message {
		m, err := NewQuery(1, "example.", TypeA)
		if err != nil {
			t.Fatal(err)
		}
		m.SetEDNS0(4096, false)
		return m
	}
	query := newMsg()
	query.GetOPT().Data.(*RDataOPT).AddOption(OptionCodePadding, nil)

	if resp := newMsg(); !PadResponseTo(query, resp, resp.WireLength(), 65535) {
		t.Fatal("unsigned response was not padded")
	}
	resp := newMsg()
	name, err := ParseName("key.")
	if err != nil {
		t.Fatal(err)
	}
	resp.Additionals = append(resp.Additionals, &ResourceRecord{Name: name, Type: TypeTSIG, Class: ClassANY, Data: &RDataRaw{TypeVal: TypeTSIG}})
	before := resp.WireLength()
	if PadResponseTo(query, resp, before, 65535) || resp.WireLength() != before {
		t.Fatalf("signed response was changed: %d bytes, before %d", resp.WireLength(), before)
	}
}
