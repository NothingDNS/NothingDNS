package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nothingdns/nothingdns/internal/config"
	"github.com/nothingdns/nothingdns/internal/util"
)

// A configuration file that was named and is not there stops the start: the
// server came up with the built-in defaults, without zones or ACL (F977).
func TestStartWithMissingConfigFileFails(t *testing.T) {
	var stdout, stderr bytes.Buffer
	missing := filepath.Join(t.TempDir(), "nothingdns.yaml")
	if code := MainDispatch([]string{"nothingdns", "-config", missing}, &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), missing) {
		t.Errorf("EXPECTED exit 1 naming the file\n ACTUAL   exit %d, %q", code, stderr.String())
	}
}

// Without -config: config.yaml here, else the system-wide file (F978).
func TestDefaultConfigPath(t *testing.T) {
	dir := t.TempDir()
	local, system := filepath.Join(dir, "config.yaml"), filepath.Join(dir, "system.yaml")
	check := func(label, want string) {
		t.Helper()
		if got := defaultConfigPath(local, system); got != want {
			t.Errorf("%s: EXPECTED %s ACTUAL %s", label, want, got)
		}
	}
	touch := func(p string) {
		t.Helper()
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	check("neither", local)
	touch(system)
	check("system only", system)
	touch(local)
	check("both", local)
}

// DNS64 turned off at runtime can be turned on again after a restart: the
// stored override kept the synthesizer from being built (F980).
func TestDNS64TurnedOffAtRuntimeCanReturn(t *testing.T) {
	off := false
	for _, c := range []struct {
		name            string
		configured      bool
		override        *config.RuntimeOverrides
		built, answered bool
	}{
		{"configured (control)", true, nil, true, true},
		{"not configured (control)", false, nil, false, false},
		{"configured, off at runtime", true, &config.RuntimeOverrides{DNS64: &config.DNS64Override{Enabled: &off}}, true, false},
	} {
		cfg := config.DefaultConfig()
		cfg.Storage.DataDir = t.TempDir()
		cfg.DNS64.Enabled, cfg.DNS64.Prefix, cfg.DNS64.PrefixLen = c.configured, "64:ff9b::", 96
		if c.override != nil {
			config.ApplyRuntimeOverrides(cfg, c.override)
		}
		mgr, err := NewSecurityManager(cfg, util.NewLogger(util.ERROR, util.TextFormat, nil))
		if err != nil {
			t.Fatal(err)
		}
		synth := mgr.Result().DNS64Synth
		if (synth != nil) != c.built || synth.IsEnabled() != c.answered {
			t.Errorf("%s: EXPECTED built=%v enabled=%v ACTUAL built=%v enabled=%v", c.name, c.built, c.answered, synth != nil, synth.IsEnabled())
		}
		mgr.Stop()
	}
}

// A view zone whose signer cannot be built is served unsigned, with an error in
// the log; the check before the start must not refuse it (F1019).
func TestViewSignerFailureDoesNotStopStart(t *testing.T) {
	dir := t.TempDir()
	zoneFile, cfgFile := filepath.Join(dir, "v.zone"), filepath.Join(dir, "c.yaml")
	const zoneText = "$ORIGIN v.example.\n$TTL 60\n@ IN SOA ns a 1 3600 600 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n"
	view := "views:\n  - name: v\n    match_clients: [127.0.0.1/32]\n    zone_files: [" + zoneFile + "]\n"
	const signing = "dnssec:\n  enabled: false\n  signing:\n    enabled: true\n    keys:\n      - private_key: /nonexistent.pem\n        type: ksk\n        algorithm: 13\n"
	for name, c := range map[string]struct {
		yaml string
		ok   bool
	}{
		"view zone":             {view + signing, true},
		"global zone (control)": {"zones: [" + zoneFile + "]\n" + signing, false},
	} {
		for path, text := range map[string]string{zoneFile: zoneText, cfgFile: c.yaml} {
			if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := validateConfigOnly(cfgFile); (err == nil) != c.ok {
			t.Errorf("%s: EXPECTED accepted=%v ACTUAL %v", name, c.ok, err)
		}
	}
}
