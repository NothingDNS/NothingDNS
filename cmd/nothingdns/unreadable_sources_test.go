package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/nothingdns/nothingdns/internal/config"
	"github.com/nothingdns/nothingdns/internal/util"
)

func loadSourcesConfig(t *testing.T, dir string) (*config.Config, error) {
	t.Helper()
	p := func(name string) string { return filepath.Join(dir, name) }
	body := fmt.Sprintf(`blocklist:
  enabled: true
  files:
    - %s
    - %s
rpz:
  enabled: true
  files:
    - %s
    - %s
geodns:
  enabled: true
  mmdb_file: %s
`, p("a.txt"), p("b.txt"), p("a.rpz"), p("b.rpz"), p("geo.mmdb"))
	path := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return loadConfig(path)
}

func writeSource(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func checkBlocked(t *testing.T, r *SecurityManagerResult, want map[string]bool) {
	t.Helper()
	for name, blocked := range want {
		if got := r.Blocklist.IsBlocked("list-" + name); got != blocked {
			t.Errorf("blocklist: list-%s blocked = %v, want %v", name, got, blocked)
		}
		if got := r.RPZEngine.QNAMEPolicy("rpz-"+name) != nil; got != blocked {
			t.Errorf("RPZ: rpz-%s blocked = %v, want %v", name, got, blocked)
		}
	}
}

// A blocklist, RPZ or GeoIP file that is missing or cannot be read must not
// keep the DNS server from starting: it runs without that file (F1035). A
// reload meanwhile applies the rest and keeps what the file held before.
func TestUnreadablePolicyFiles(t *testing.T) {
	logger := util.NewLogger(util.FATAL, util.TextFormat, nil)
	dir := t.TempDir()
	writeSource(t, dir, "a.txt", "list-a.example\n")
	writeSource(t, dir, "a.rpz", "rpz-a.example 300 IN CNAME .\n")
	writeSource(t, dir, "geo.mmdb", "not a database")

	cfg, err := loadSourcesConfig(t, dir)
	if err != nil {
		t.Fatalf("server does not start: %v", err)
	}
	mgr, err := NewSecurityManager(cfg, logger)
	if err != nil {
		t.Fatalf("server does not start: %v", err)
	}
	checkBlocked(t, mgr.Result(), map[string]bool{"a.example": true, "b.example": false})

	reload := func() {
		t.Helper()
		cfg, err := loadSourcesConfig(t, dir)
		if err != nil {
			t.Fatalf("reload refused: %v", err)
		}
		next, _, err := reloadSecurityComponents(cfg, mgr, nil, nil, logger)
		if err != nil {
			t.Fatalf("reload refused: %v", err)
		}
		mgr = next
	}
	defer func() { mgr.Stop() }()

	// The files appear: a reload reads them.
	writeSource(t, dir, "b.txt", "list-b.example\n")
	writeSource(t, dir, "b.rpz", "rpz-b.example 300 IN CNAME .\n")
	reload()
	checkBlocked(t, mgr.Result(), map[string]bool{"a.example": true, "b.example": true})

	// They disappear again, twice reloaded: their rules stay, and the change
	// to the other files is applied.
	for _, name := range []string{"b.txt", "b.rpz"} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	writeSource(t, dir, "a.txt", "list-c.example\n")
	writeSource(t, dir, "a.rpz", "rpz-c.example 300 IN CNAME .\n")
	for range 2 {
		reload()
		checkBlocked(t, mgr.Result(), map[string]bool{"a.example": false, "b.example": true, "c.example": true})
	}
}
