package config

import (
	"strings"
	"testing"
)

// A zero or negative shutdown_timeout skipped the graceful shutdown (F935).
func TestShutdownTimeoutMustBePositive(t *testing.T) {
	for value, ok := range map[string]bool{"": true, "1ms": true, "30s": true, "0s": false, "0": false, "-5s": false, "soon": false} {
		cfg := DefaultConfig()
		cfg.ShutdownTimeout = value
		if got := !strings.Contains(strings.Join(cfg.Validate(), "\n"), "shutdown_timeout"); got != ok {
			t.Errorf("shutdown_timeout %q accepted = %v, want %v", value, got, ok)
		}
	}
}
