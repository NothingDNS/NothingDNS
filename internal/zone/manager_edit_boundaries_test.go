package zone

import (
	"errors"
	"strings"
	"testing"
)

func TestManagerEditBoundaries(t *testing.T) {
	m := NewManager()
	if err := m.CreateZone("x.", 300, &SOARecord{MName: "ns", Serial: 1}, []NSRecord{{NSDName: "ns"}}); err != nil {
		t.Fatal(err)
	}
	z, ok := m.Get("x.")
	if !ok {
		t.Fatal("missing zone")
	}
	if z.NS[0].TTL != 300 {
		t.Error("NS TTL differs from apex record")
	}
	for _, v := range []string{"192.0.2.1", "192.0.2.2"} {
		if err := m.AddRecord("x", Record{Name: "a", Type: "A", RData: v, TTL: 10}); err != nil {
			t.Fatal(err)
		}
	}
	before := z.SOA.Serial
	if err := m.UpdateRecord("x", "a", "A", "192.0.2.1", Record{Name: "a", Type: "A", RData: "192.0.2.2", TTL: 50}); !errors.Is(err, ErrRecordExists) || before != z.SOA.Serial {
		t.Errorf("duplicate edit err=%v serial=%d", err, z.SOA.Serial)
	}
	if err := m.DeleteRecord("x", "@", "NS"); err != nil {
		t.Fatal(err)
	}
	out, err := m.ExportZone("x")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "\tNS\t") || len(z.NS) != 0 {
		t.Errorf("deleted NS returned in export %q", out)
	}
}
func TestManagerSOANames(t *testing.T) {
	if s, err := SOAMailbox("", "."); err != nil || s != "hostmaster." {
		t.Errorf("root mailbox %s, %v", s, err)
	}
	if _, err := SOAMailbox("admin@bad..test", "x."); err == nil {
		t.Error("invalid mailbox accepted")
	}
}
