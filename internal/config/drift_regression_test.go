package config

import (
	"strings"
	"testing"

	"github.com/nothingdns/nothingdns/internal/util"
)

// "allow 10.0.0.0/8" written without a list used to be dropped, and allowed all
// clients (F976). A value that cannot be used is still dropped, but with a
// warning, and does not keep the server down (F1019).
func TestACLNetworksAndTypesValues(t *testing.T) {
	const net10, all = "10.0.0.0/8", "THE RULE MATCHES EVERY "
	for _, c := range []struct {
		name, body, networks, types, warning string
	}{
		{"list (control)", "    networks: [10.0.0.0/8]\n    types: [A]\n", net10, "A", ""},
		{"block list (control)", "    networks:\n      - 10.0.0.0/8\n    types:\n      - A\n", net10, "A", ""},
		{"no keys (control)", "", "", "", ""},
		{"one value", "    networks: 10.0.0.0/8\n    types: A\n", net10, "A", ""},
		{"one address", "    networks: 10.0.0.1\n", "10.0.0.1", "", ""},
		{"networks without a value", "    networks:\n", "", "", all + "CLIENT"},
		{"networks empty list", "    networks: []\n", "", "", all + "CLIENT"},
		{"networks as a mapping", "    networks:\n      a: 10.0.0.0/8\n", "", "", all + "CLIENT"},
		{"networks any", "    networks: any\n", "", "", all + "CLIENT"},
		{"two networks in one string", "    networks: \"10.0.0.0/8, 10.1.0.0/16\"\n", "", "", all + "CLIENT"},
		{"types without a value", "    networks: [10.0.0.0/8]\n    types:\n", net10, "", all + "QUERY TYPE"},
		{"types all", "    networks: [10.0.0.0/8]\n    types: all\n", net10, "", all + "QUERY TYPE"},
	} {
		var cfg *Config
		var err error
		out := captureWarnings(t, func() { cfg, err = UnmarshalYAML("acl:\n  - name: r\n    action: allow\n" + c.body) })
		if err != nil || len(cfg.ACL) != 1 || len(cfg.Validate()) != 0 {
			t.Errorf("%s: EXPECTED it to load ACTUAL %v", c.name, err)
			continue
		}
		networks, types := strings.Join(cfg.ACL[0].Networks, " "), strings.Join(cfg.ACL[0].Types, " ")
		if networks != c.networks || types != c.types || strings.Contains(out, all) != (c.warning != "") || !strings.Contains(out, c.warning) {
			t.Errorf("%s\n EXPECTED networks %q types %q warning %q\n ACTUAL   networks %q types %q warning %q",
				c.name, c.networks, c.types, c.warning, networks, types, out)
		}
	}
	// An entry in a list has always been checked.
	cfg, err := UnmarshalYAML("acl:\n  - name: r\n    action: allow\n    networks: [bad]\n")
	if err != nil || len(cfg.Validate()) == 0 {
		t.Errorf("networks: [bad]: EXPECTED a validation error (%v)", err)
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
