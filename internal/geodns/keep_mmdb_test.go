package geodns

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

// A reload whose database cannot be read keeps the previous one (F1035).
func TestKeepMMDB(t *testing.T) {
	path := filepath.Join(t.TempDir(), "geo.mmdb")
	if err := os.WriteFile(path, keepTestDatabase(t), 0o600); err != nil {
		t.Fatal(err)
	}
	old := NewEngine(Config{Enabled: true})
	if err := old.LoadMMDB(path); err != nil {
		t.Fatal(err)
	}
	ip := net.ParseIP("1.2.3.4")
	want := old.LookupCountry(ip)
	if want == "" {
		t.Fatal("control: the database has no country for the address")
	}
	next := NewEngine(Config{Enabled: true})
	if next.KeepMMDB(nil) || next.KeepMMDB(NewEngine(Config{})) {
		t.Error("KeepMMDB reports a database that does not exist")
	}
	if !next.KeepMMDB(old) {
		t.Fatal("the previous database is not kept")
	}
	if got := next.LookupCountry(ip); got != want {
		t.Errorf("country = %q, want %q", got, want)
	}
}

func keepTestDatabase(t *testing.T) []byte {
	t.Helper()
	b := &mmdbBuilder{}
	ref, err := b.addData(map[string]interface{}{"country": map[string]interface{}{"iso_code": "DE"}})
	if err != nil {
		t.Fatal(err)
	}
	b.addNode(ref, ref)
	data, err := b.build(4)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
