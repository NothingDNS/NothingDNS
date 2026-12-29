package main

import (
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/nothingdns/nothingdns/internal/config"
	"github.com/nothingdns/nothingdns/internal/util"
)

// listServer replaces the network for blocklist downloads: it serves a list
// with the name url.example, or fails while down is set.
type listServer struct{ down atomic.Bool }

func (s *listServer) RoundTrip(*http.Request) (*http.Response, error) {
	if s.down.Load() {
		return nil, errors.New("network is unreachable")
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader("0.0.0.0 url.example\n")),
		Header:     make(http.Header),
	}, nil
}

func newListServer(t *testing.T) *listServer {
	t.Helper()
	s, old := &listServer{}, http.DefaultTransport
	http.DefaultTransport = s
	t.Cleanup(func() { http.DefaultTransport = old })
	return s
}

func blocklistTestConfig(t *testing.T, url string) *config.Config {
	t.Helper()
	file := filepath.Join(t.TempDir(), "list.txt")
	if err := os.WriteFile(file, []byte("0.0.0.0 file.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Blocklist.Enabled = true
	cfg.Blocklist.Files = []string{file}
	cfg.Blocklist.URLs = []string{url}
	return cfg
}

// A list that cannot be downloaded must not keep the DNS server from
// starting: the other sources are used without it (F1034).
func TestStartWithUnavailableBlocklistURL(t *testing.T) {
	logger := util.NewLogger(util.FATAL, util.TextFormat, nil)
	for _, tc := range []struct {
		name, url    string
		down, listed bool
	}{
		{"control", "https://198.51.100.1/list.txt", false, true},
		{"download fails", "https://198.51.100.1/list.txt", true, false},
		{"address not allowed", "https://lists.example/list.txt", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			newListServer(t).down.Store(tc.down)
			mgr, err := NewSecurityManager(blocklistTestConfig(t, tc.url), logger)
			if err != nil {
				t.Fatalf("server does not start: %v", err)
			}
			defer mgr.Stop()
			bl := mgr.Result().Blocklist
			if !bl.IsBlocked("file.example") {
				t.Error("the file source is not applied")
			}
			if got := bl.IsBlocked("url.example"); got != tc.listed {
				t.Errorf("url.example blocked = %v, want %v", got, tc.listed)
			}
		})
	}
}

// A reload while a list's server is down applies the new configuration and
// keeps the entries that list had (F1034).
func TestReloadKeepsEntriesOfUnavailableBlocklistURL(t *testing.T) {
	logger := util.NewLogger(util.FATAL, util.TextFormat, nil)
	srv := newListServer(t)
	cfg := blocklistTestConfig(t, "https://198.51.100.1/list.txt")
	current, err := NewSecurityManager(cfg, logger)
	if err != nil {
		t.Fatal(err)
	}
	srv.down.Store(true)
	if err := os.WriteFile(cfg.Blocklist.Files[0], []byte("0.0.0.0 new.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	next, result, err := reloadSecurityComponents(cfg, current, nil, nil, logger)
	if err != nil {
		current.Stop()
		t.Fatalf("reload refused: %v", err)
	}
	defer next.Stop()
	for name, want := range map[string]bool{"new.example": true, "file.example": false, "url.example": true} {
		if got := result.Blocklist.IsBlocked(name); got != want {
			t.Errorf("%s blocked = %v, want %v", name, got, want)
		}
	}
}

// -validate-config names what the server will not use, but calls the config
// valid (F1034, F1035); -validate-production-config refuses missing files.
func TestValidateReportsUnusableSources(t *testing.T) {
	var log strings.Builder
	old := util.GetDefaultLogger()
	util.SetDefaultLogger(util.NewLogger(util.WARN, util.TextFormat, &log))
	defer util.SetDefaultLogger(old)
	path := filepath.Join(t.TempDir(), "c.yaml")
	body := `blocklist:
  enabled: true
  files:
    - /nonexistent/list.txt
  urls:
    - https://lists.example/list.txt
    - https://198.51.100.1/list.txt
rpz:
  enabled: true
  zones:
    - name: policy
      file: /nonexistent/policy.rpz
geodns:
  enabled: true
  mmdb_file: /nonexistent/geo.mmdb
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateConfigOnly(path); err != nil {
		t.Fatal(err)
	}
	got := log.String()
	for _, want := range []string{"https://lists.example/list.txt is NOT USED", "/nonexistent/list.txt", "/nonexistent/policy.rpz", "/nonexistent/geo.mmdb"} {
		if !strings.Contains(got, want) {
			t.Errorf("no warning about %s in %q", want, got)
		}
	}
	if strings.Contains(got, "198.51.100.1") {
		t.Errorf("a usable URL is reported: %q", got)
	}
	if err := validateProductionConfigOnly(path); err == nil {
		t.Error("the production check accepts missing files")
	}
}
