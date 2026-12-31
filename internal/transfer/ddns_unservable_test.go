package transfer

import (
	"strings"
	"testing"

	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/zone"
)

// An UPDATE with one of these was applied and written to the zone file, which
// the parser then refused: the server did not start again.
func TestApplyUpdateRefusesUnservableRecords(t *testing.T) {
	const text = "$ORIGIN u.test.\n$TTL 300\n@ SOA ns a 1 2 3 4 5\n@ NS ns.x.\n"
	for _, op := range []UpdateOperation{
		{Name: "-foo.u.test.", Type: protocol.TypeA, RData: "192.0.2.1"},
		{Name: "$x.u.test.", Type: protocol.TypeA, RData: "192.0.2.1"},
		{Name: "c.u.test.", Type: protocol.TypeCNAME, RData: "-foo.x."},
		{Name: "m.u.test.", Type: protocol.TypeMX, RData: "5 a;b.x."},
	} {
		z, err := zone.ParseFile("u", strings.NewReader(text))
		if err != nil {
			t.Fatal(err)
		}
		ok := UpdateOperation{Name: "ok.u.test.", Type: protocol.TypeA, TTL: 60, RData: "192.0.2.1"}
		if err := ApplyUpdate(z, &UpdateRequest{Updates: []UpdateOperation{ok, op}}); err == nil {
			t.Errorf("%s %s was accepted", op.Name, op.RData)
		}
		if len(z.Records["ok.u.test."]) != 0 {
			t.Errorf("%s: the update was applied in part", op.Name)
		}
	}
}
