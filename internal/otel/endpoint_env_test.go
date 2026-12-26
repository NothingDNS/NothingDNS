package otel

import "testing"

// OTEL_EXPORTER_OTLP_ENDPOINT is a base URL that the signal path is added to;
// the traces variable names the full URL (F932).
func TestOTLPEndpointFromEnv(t *testing.T) {
	for _, tc := range []struct{ base, traces, want string }{
		{"", "", ""},
		{"http://c:4318", "", "http://c:4318/v1/traces"},
		{"http://c:4318/", "", "http://c:4318/v1/traces"},
		{"https://c/otlp", "", "https://c/otlp/v1/traces"},
		{"https://c/otlp/", "", "https://c/otlp/v1/traces"},
		{"http://c:4318/v1/traces", "", "http://c:4318/v1/traces"},
		{"http://c/otlp/v1/traces/", "", "http://c/otlp/v1/traces"},
		{"c:4318", "", "c:4318/v1/traces"},
		{"http://c/otlp", "http://t/custom", "http://t/custom"},
	} {
		t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", tc.base)
		t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", tc.traces)
		if got := otlpEndpointFromEnv(); got != tc.want {
			t.Errorf("base %q traces %q: %q, want %q", tc.base, tc.traces, got, tc.want)
		}
	}
}
