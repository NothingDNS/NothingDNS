package zone

import (
	"strings"
	"testing"

	"github.com/nothingdns/nothingdns/internal/protocol"
)

func writeBackZone(t *testing.T) *Manager {
	t.Helper()
	m := NewManager()
	m.SetZoneDir(t.TempDir())
	if err := m.CreateZone("w.test.", 300, &SOARecord{MName: "ns1", RName: "a.w.test."}, []NSRecord{{NSDName: "ns1"}}); err != nil {
		t.Fatal(err)
	}
	return m
}

// A record that the zone-file parser refuses kept the server from starting.
func TestUnservableOwnerNamesAreRefused(t *testing.T) {
	m := writeBackZone(t)
	long := strings.Repeat(strings.Repeat("a", 60)+".", 4)
	for _, name := range []string{"-foo", "foo-", "a..b", "$x", "$ttl", "@.w.test.", `a\.b`, `\097`, "ünï", long + "aaaaaaa"} {
		if err := m.AddRecord("w.test.", Record{Name: name, Type: "A", TTL: 60, RData: "192.0.2.1"}); err == nil {
			t.Errorf("%q was accepted", name)
		}
	}
	for _, name := range []string{"@", "", "*", "_s._tcp", "In", "60", "x.w.test."} {
		if err := m.AddRecord("w.test.", Record{Name: name, Type: "A", TTL: 60, RData: "192.0.2.2"}); err != nil && name != "" {
			t.Errorf("%q: %v", name, err)
		}
	}
	if err := m.Reload("w.test."); err != nil {
		t.Fatal(err)
	}
}

func TestUnservableZoneNamesAreRefused(t *testing.T) {
	for _, name := range []string{"-z.test", "$z.test", "a..z.test", `z\.test`, "z z.test", "z;.test"} {
		m := NewManager()
		m.SetZoneDir(t.TempDir())
		if err := m.CreateZone(name, 300, &SOARecord{MName: "ns1.x."}, []NSRecord{{NSDName: "ns1.x."}}); err == nil {
			t.Errorf("%q was accepted", name)
		}
	}
}

func TestWrittenRecordsKeepTheirValue(t *testing.T) {
	records := []Record{
		{Type: "CAA", RData: "0 issue ca.example;x=1"},
		{Type: "CAA", RData: "0 iodef mailto:a(b)c"},
		{Type: "CAA", RData: "0 issue a  b"},
		{Type: "HINFO", RData: "cpu os;x"},
		{Type: "HINFO", RData: `a\;b c`},
		{Type: "URI", RData: "10 1 https://e.org/a;b"},
		{Type: "TXT", RData: `"a" b`},
		{Type: "TXT", RData: `"a""b"`},
		{Type: "TXT", RData: "  lead  trail  "},
		{Type: "TXT", RData: `v=DKIM1\; p=x`},
		{Type: "TXT", RData: "v=spf1 mx; (x) -all"},
	}
	for _, r := range records {
		m := writeBackZone(t)
		r.Name, r.TTL = "r", 60
		want := protocol.ParseRDataText(r.Type, r.RData)
		if err := m.AddRecord("w.test.", r); err != nil {
			t.Fatal(err)
		}
		if err := m.Reload("w.test."); err != nil {
			t.Errorf("%s %s: %v", r.Type, r.RData, err)
			continue
		}
		got, err := m.GetRecords("w.test.", "r")
		if err != nil || len(got) != 1 || !sameWireData(want, protocol.ParseRDataText(r.Type, got[0].RData)) {
			t.Errorf("%s %s came back as %v (%v)", r.Type, r.RData, got, err)
		}
	}
}

// Snapshots and stored secondary zones of earlier releases can hold them.
func TestParseStoredSkipsNamesLikeDirectives(t *testing.T) {
	z, err := ParseStored("s", strings.NewReader("$ORIGIN w.test.\n$TTL 300\n@\t300\tIN\tSOA\tns a 1 2 3 4 5\n@\t300\tIN\tNS\tns\n$ttl\t77\tIN\tA\t192.0.2.1\n$x\t77\tIN\tA\t192.0.2.1\na\t77\tIN\tA\t192.0.2.1\n"))
	if err != nil {
		t.Fatal(err)
	}
	if z.DefaultTTL != 300 || len(z.Warnings) != 2 || len(z.Records["a.w.test."]) != 1 {
		t.Errorf("TTL %d, warnings %v, records %v", z.DefaultTTL, z.Warnings, z.Records)
	}
}

// plainlyQuoted skips the read-back check, so it must never be wrong.
func TestPlainlyQuotedTextReadsBack(t *testing.T) {
	parts := []string{`"`, `\`, ";", "(", ")", " ", "a", "0", `"a"`, `\"`, "."}
	skipped := 0
	for _, typ := range []struct{ name, prefix, suffix string }{{"TXT", "", ""}, {"HINFO", "", ""}, {"CAA", "0 issue ", ""}, {"URI", "1 1 ", ""}, {"NAPTR", `1 1 "u" "s" `, " ."}} {
		var walk func(text string, depth int)
		walk = func(text string, depth int) {
			r := Record{Type: typ.name, RData: typ.prefix + text + typ.suffix}
			if rd := protocol.ParseRDataText(r.Type, r.RData); rd != nil && plainlyQuoted(r) {
				skipped++
				if !readsBackAs(rd, r.Type, plainRDataForZone(r)) {
					t.Errorf("%s %s is not read back unchanged", r.Type, r.RData)
				}
			}
			if depth > 0 {
				for _, p := range parts {
					walk(text+p, depth-1)
				}
			}
		}
		walk("", 3)
	}
	if skipped < 100 {
		t.Fatalf("only %d texts checked", skipped)
	}
}
