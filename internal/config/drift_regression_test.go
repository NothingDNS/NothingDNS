package config

import (
	"strings"
	"testing"

	"github.com/nothingdns/nothingdns/internal/util"
)

// A networks or types value that is not a list used to be dropped, and a rule
// without one matches everyone: "allow 10.0.0.0/8" allowed all clients (F976).
func TestACLNetworksAndTypesNeverDropped(t *testing.T) {
	rule := func(body string) string { return "acl:\n  - name: r\n    action: allow\n" + body }
	for _, c := range []struct {
		name, yaml, want string // want "" = accepted
	}{
		{"list (control)", rule("    networks: [10.0.0.0/8]\n    types: [A]\n"), ""},
		{"block list (control)", rule("    networks:\n      - 10.0.0.0/8\n    types:\n      - A\n"), ""},
		{"one value", rule("    networks: 10.0.0.0/8\n    types: A\n"), ""},
		{"networks without a value", rule("    networks:\n"), "acl[0]: networks: empty"},
		{"networks empty list", rule("    networks: []\n"), "acl[0]: networks: empty"},
		{"types without a value", rule("    networks: [10.0.0.0/8]\n    types:\n"), "acl[0]: types: empty"},
		{"networks as a mapping", rule("    networks:\n      a: 10.0.0.0/8\n"), "acl[0]: networks: expected a list"},
	} {
		cfg, err := UnmarshalYAML(c.yaml)
		if c.want != "" {
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s\n EXPECTED error %q\n ACTUAL   %v, rules %+v", c.name, c.want, err, cfg)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if r := cfg.ACL[0]; len(r.Networks) != 1 || r.Networks[0] != "10.0.0.0/8" || len(r.Types) != 1 || r.Types[0] != "A" {
			t.Errorf("%s\n EXPECTED networks [10.0.0.0/8] types [A]\n ACTUAL   networks %v types %v", c.name, r.Networks, r.Types)
		}
	}
	cfg, err := UnmarshalYAML(rule(""))
	if err != nil || len(cfg.ACL) != 1 {
		t.Errorf("rule without networks (matches all, control): %v %v", cfg, err)
	}
}

// server.http without bind listens on the documented :8080. It was "", for
// which the listener takes a random port (F979).
func TestHTTPBindDefault(t *testing.T) {
	for yaml, want := range map[string]string{
		"server:\n  http:\n    enabled: true\n":                           ":8080",
		"server:\n  http:\n    enabled: true\n    bind: 127.0.0.1:9000\n": "127.0.0.1:9000",
	} {
		cfg, err := UnmarshalYAML(yaml)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Server.HTTP.Bind != want {
			t.Errorf("%q\n EXPECTED bind %q\n ACTUAL   %q", yaml, want, cfg.Server.HTTP.Bind)
		}
	}
}

// The older rrl key names are applied, so they are not reported as typos (F986).
func TestRRLAliasesNotReportedUnknown(t *testing.T) {
	var out strings.Builder
	old := util.GetDefaultLogger()
	util.SetDefaultLogger(util.NewLogger(util.WARN, util.TextFormat, &out))
	defer util.SetDefaultLogger(old)
	cfg, err := UnmarshalYAML("rrl:\n  enabled: true\n  rate_limit: 7\n  max_table_size: 11\n  rate_limt: 9\n")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RRL.Rate != 7 || cfg.RRL.MaxBuckets != 11 {
		t.Errorf("aliases not applied: %+v", cfg.RRL)
	}
	if !strings.Contains(out.String(), `"rate_limt"`) {
		t.Errorf("control: a real typo was not reported: %q", out.String())
	}
	if strings.Contains(out.String(), `"rate_limit"`) || strings.Contains(out.String(), `"max_table_size"`) {
		t.Errorf("EXPECTED no warning for the aliases\n ACTUAL %s", out.String())
	}
}
