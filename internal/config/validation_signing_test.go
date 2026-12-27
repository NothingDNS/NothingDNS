package config

import "testing"

// dnssec.signing works with dnssec.enabled off (validation of other servers'
// answers), so it is checked then as well (F974).
func TestSigningValidatedWithoutDNSSECValidation(t *testing.T) {
	for _, validation := range []bool{true, false} {
		for want, mutate := range map[string]func(*SigningConfig){
			"":                                   func(*SigningConfig) {},
			"at least one key must be specified": func(s *SigningConfig) { s.Keys = nil },
			"private_key is required":            func(s *SigningConfig) { s.Keys[0].PrivateKey = "" },
			"invalid type":                       func(s *SigningConfig) { s.Keys[0].Type = "csk" },
			"invalid signature_validity":         func(s *SigningConfig) { s.SignatureValidity = "30d" },
			"exceeds the maximum":                func(s *SigningConfig) { s.NSEC3 = &NSEC3Config{Iterations: 151} },
		} {
			c := DefaultConfig()
			c.DNSSEC.Enabled = validation
			c.DNSSEC.Signing = SigningConfig{Enabled: true, Keys: []KeyConfig{{PrivateKey: "/k", Type: "ksk", Algorithm: 13}}}
			mutate(&c.DNSSEC.Signing)
			errs := c.Validate()
			if want == "" {
				if len(errs) != 0 {
					t.Errorf("dnssec.enabled=%v: valid signing config refused: %v", validation, errs)
				}
			} else if !containsErr(errs, want) {
				t.Errorf("dnssec.enabled=%v\n EXPECTED an error with %q\n ACTUAL   %v", validation, want, errs)
			}
		}
	}
}
