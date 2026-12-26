package config

import (
	"strings"
	"testing"
)

// An endpoint the OTLP/HTTP exporter cannot use is a config error; the SDK
// would export to localhost:4318 instead (F934).
func TestTracingEndpointValidation(t *testing.T) {
	for endpoint, ok := range map[string]bool{
		"":                                 true,
		"http://localhost:4318":            true,
		"https://collector/base/v1/traces": true,
		"collector:4318":                   true,
		"http://[2001:db8::1]:4318":        true,
		"http://collector:43x8":            false,
		"grpc://collector:4317":            false,
		"http://":                          false,
		"http://:4318":                     false,
	} {
		cfg := DefaultConfig()
		cfg.Tracing.Endpoint = endpoint
		for _, enabled := range []bool{true, false} {
			cfg.Tracing.Enabled = enabled
			got := !strings.Contains(strings.Join(cfg.Validate(), "\n"), "tracing: endpoint")
			if want := ok || !enabled; got != want {
				t.Errorf("endpoint %q enabled=%v: accepted = %v, want %v", endpoint, enabled, got, want)
			}
		}
	}
}
