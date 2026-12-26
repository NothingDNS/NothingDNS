package config

import (
	"fmt"
	"math"
	"net/url"
	"strconv"
	"strings"
)

// TracingConfig contains distributed tracing settings. When Enabled and an
// Endpoint (or OTEL_EXPORTER_OTLP_* env var) is set, spans are batch-exported
// over OTLP/HTTP to the collector; otherwise they stay in a bounded in-memory
// recorder.
type TracingConfig struct {
	// Enable tracing
	Enabled bool `yaml:"enabled"`

	// Trace verbosity level: none | basic | detailed | verbose
	Level string `yaml:"level"`

	// SampleRate is the fraction of traces kept (0.0-1.0, default 1.0)
	SampleRate float64 `yaml:"sample_rate"`

	// Endpoint is the OTLP collector endpoint, e.g. http://localhost:4318
	Endpoint string `yaml:"endpoint"`
}

// validateTracing rejects an endpoint the OTLP/HTTP exporter cannot use. The
// SDK does not refuse one: it exports to localhost:4318 instead (F934).
func (c *Config) validateTracing() []string {
	endpoint := c.Tracing.Endpoint
	if !c.Tracing.Enabled || endpoint == "" {
		return nil
	}
	if !strings.Contains(endpoint, "://") {
		endpoint = "http://" + endpoint // as otel.NewTracer reads it
	}
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return []string{fmt.Sprintf("tracing: endpoint %q must be an http:// or https:// URL (OTLP/HTTP, e.g. http://localhost:4318)", c.Tracing.Endpoint)}
	}
	return nil
}

func unmarshalTracing(node *Node, cfg *TracingConfig) error {
	if node.Type != NodeMapping {
		return fmt.Errorf("expected mapping")
	}

	cfg.Enabled = getBool(node, "enabled", cfg.Enabled)
	cfg.Level = node.GetString("level")
	if cfg.Level == "" {
		cfg.Level = "basic"
	}
	cfg.Endpoint = node.GetString("endpoint")

	if sr := node.Get("sample_rate"); sr != nil && sr.Type != NodeScalar {
		return fmt.Errorf("tracing.sample_rate must be a scalar number in [0, 1]")
	}
	if sr := node.GetString("sample_rate"); sr != "" {
		v, err := strconv.ParseFloat(sr, 64)
		if err != nil || math.IsNaN(v) || v < 0 || v > 1 {
			return fmt.Errorf("tracing.sample_rate must be a number in [0, 1], got %q", sr)
		}
		cfg.SampleRate = v
	} else if cfg.SampleRate == 0 {
		cfg.SampleRate = 1.0
	}

	return nil
}
