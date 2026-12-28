package config

import "testing"

func TestParseRenewSerial(t *testing.T) {
	for yaml, want := range map[string]bool{
		"":                          false,
		"    renew_serial: false\n": false,
		"    renew_serial: true\n":  true,
	} {
		cfg, err := UnmarshalYAML("dnssec:\n  signing:\n    enabled: true\n    keys:\n      - private_key: /k\n" + yaml)
		if err != nil || cfg.DNSSEC.Signing.RenewSerial != want {
			t.Errorf("%q: EXPECTED %v ACTUAL %v %v", yaml, want, cfg, err)
		}
	}
}
