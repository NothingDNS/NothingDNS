package zone

import (
	"github.com/nothingdns/nothingdns/internal/protocol"
	"strings"
	"testing"
)

func TestZonePresentationPreservesWireOctets(t *testing.T) {
	for _, record := range []string{"TXT \\# 2 0161", "TXT \"\\\\#\"", "MX \\# 7 000103612e6200", "SVCB 1 . alpn=\"a\\tb\"", "HTTPS 1 . dohpath=\"/a;b\""} {
		typ, data, _ := strings.Cut(record, " ")
		want := protocol.ParseRDataText(typ, data)
		if want == nil {
			t.Fatal(record)
		}
		text := "$ORIGIN example.\na " + record + "\n"
		for pass := 0; pass < 2; pass++ {
			q, err := ParseFile("example", strings.NewReader(text))
			if err != nil {
				t.Errorf("%s pass %d: %v", record, pass, err)
				break
			}
			r := q.Lookup("a.example.", typ)
			if len(r) != 1 {
				t.Errorf("missing %s", record)
				break
			}
			got := protocol.ParseRDataText(typ, r[0].RData)
			if got == nil || got.String() != want.String() {
				t.Errorf("%s became %q", record, r[0].RData)
				break
			}
			if mx, ok := want.(*protocol.RDataMX); ok && !mx.Exchange.Equal(got.(*protocol.RDataMX).Exchange) {
				t.Errorf("MX label boundary lost via %q", r[0].RData)
			}
			text, err = WriteZone(q)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
}
func TestParsedNameserverMetadata(t *testing.T) {
	q, err := ParseFile("example", strings.NewReader("$ORIGIN example.\n@ SOA n h 1 2 3 4 55\n@ NS n\noutside. NS m\nsub 0 NS ns\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(q.NS) != 2 || q.NS[0].TTL != 55 || q.NS[1].TTL != 0 {
		t.Errorf("unexpected NS list %+v", q.NS)
	}
}
