package config

import (
	"strings"
	"testing"
)

// Settings that releases up to 1.5.2 ignored without a word kept 1.5.3 from
// starting. They are ignored again, with a warning (F1019).
func TestUnusableSettingsWarnInsteadOfFailing(t *testing.T) {
	const key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	signing := func(rest string) string {
		return "dnssec:\n  enabled: false\n  signing:\n    enabled: true\n" + rest
	}
	const keys = "    keys:\n      - private_key: /k\n        type: ksk\n        algorithm: 13\n"
	type check func(*Config) bool
	validity := func(want string) check {
		return func(c *Config) bool {
			return c.DNSSEC.Signing.Enabled && c.DNSSEC.Signing.SignatureValidity == want
		}
	}
	unsigned := func(c *Config) bool { return !c.DNSSEC.Signing.Enabled }
	for _, c := range []struct {
		name, yaml, warning string
		ok                  check
	}{
		{"valid signing (control)", signing(keys + "    signature_validity: 48h\n"), "", validity("48h")},
		{"validity 30d", signing(keys + "    signature_validity: 30d\n"), "using the default, 720h", validity("")},
		{"validity -1h", signing(keys + "    signature_validity: -1h\n"), "using the default, 720h", validity("")},
		{"nsec3 151", signing(keys + "    nsec3:\n      iterations: 151\n"), "using 0", func(c *Config) bool { return c.DNSSEC.Signing.NSEC3.Iterations == 0 }},
		{"nsec3 150 (control)", signing(keys + "    nsec3:\n      iterations: 150\n"), "", func(c *Config) bool { return c.DNSSEC.Signing.NSEC3.Iterations == 150 }},
		{"key type", signing(strings.Replace(keys, "ksk", "csk", 1)), "used as zsk", func(c *Config) bool { return c.DNSSEC.Signing.Keys[0].Type == "zsk" }},
		{"no private_key", signing(strings.Replace(keys, "/k", `""`, 1)), "SERVED UNSIGNED", unsigned},
		{"no keys", signing(""), "SERVED UNSIGNED", unsigned},
		{"consensus_mode", "cluster:\n  enabled: true\n  consensus_mode: Raft\n  encryption_key: " + key + "\n", "running as swim", func(c *Config) bool { return c.Cluster.ConsensusMode == "swim" }},
	} {
		var cfg *Config
		var err error
		out := captureWarnings(t, func() { cfg, err = UnmarshalYAML(c.yaml) })
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if errs := cfg.Validate(); len(errs) != 0 {
			t.Errorf("%s: EXPECTED no error ACTUAL %v", c.name, errs)
		}
		if (out == "") != (c.warning == "") || !strings.Contains(out, c.warning) || !c.ok(cfg) {
			t.Errorf("%s: EXPECTED warning %q ACTUAL %q, signing %+v, mode %q", c.name, c.warning, out, cfg.DNSSEC.Signing, cfg.Cluster.ConsensusMode)
		}
	}
	// With dnssec.enabled this was an error before 1.5.3 too.
	cfg, err := UnmarshalYAML(strings.Replace(signing(keys+"    signature_validity: 30d\n"), "enabled: false", "enabled: true", 1))
	if err != nil || len(cfg.Validate()) == 0 {
		t.Errorf("dnssec.enabled: EXPECTED a validation error (%v)", err)
	}
}
