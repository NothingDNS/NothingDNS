package protocol

import "testing"

// F913: EscapedString must equal String for ordinary names and never render
// two different names alike (a label may hold '.' or '\', RFC 2181 §11).
func TestEscapedString(t *testing.T) {
	for _, s := range []string{".", "com.", "www.example.com.", "_sip._tcp.example.com."} {
		n, err := ParseName(s)
		if err != nil {
			t.Fatal(err)
		}
		if got := n.EscapedString(); got != n.String() {
			t.Errorf("%q: EscapedString = %q, want String() %q", s, got, n.String())
		}
	}
	cases := map[string][]string{
		`www\.example.com.`: {"www.example", "com"},
		`www.example.com.`:  {"www", "example", "com"},
		`a\\.b.`:            {`a\`, "b"},
		`a\\\.b.`:           {`a\.b`},
	}
	for want, labels := range cases {
		if got := NewName(labels, true).EscapedString(); got != want {
			t.Errorf("%q: EscapedString = %q, want %q", labels, got, want)
		}
	}
	var nilName *Name
	if nilName.EscapedString() != "." {
		t.Error("nil name")
	}
}
