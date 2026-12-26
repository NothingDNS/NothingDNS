package main

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nothingdns/nothingdns/internal/config"
	"github.com/nothingdns/nothingdns/internal/otel"
	"github.com/nothingdns/nothingdns/internal/util"
)

func tracerWithSpan(endpoint string) *otel.Tracer {
	tr := otel.NewTracer(otel.Config{Enabled: true, SampleRate: 1, Endpoint: endpoint})
	_, span := tr.StartSpan(context.Background(), "dns.query")
	tr.EndSpan(span, nil)
	return tr
}

// A collector that accepts connections and never answers must not use up the
// time left for the shutdown (F931).
func TestStopTracerCollectorHangs(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0") // never accepted: the kernel completes the handshake
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	stopTracer(ctx, tracerWithSpan("http://"+ln.Addr().String()), util.NewLogger(util.WARN, util.TextFormat, &out))
	if ctx.Err() != nil {
		t.Fatal("the flush used up the whole shutdown timeout")
	}
	if !strings.Contains(out.String(), "Failed to shut down tracer") {
		t.Fatalf("no warning about the lost spans: %q", out.String())
	}
}

func TestStopTracerFlushes(t *testing.T) {
	got := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got <- r.URL.Path }))
	defer srv.Close()
	logger := util.NewLogger(util.ERROR, util.TextFormat, nil)
	stopTracer(context.Background(), nil, logger) // tracing off
	stopTracer(context.Background(), tracerWithSpan(srv.URL), logger)
	select {
	case p := <-got:
		if p != "/v1/traces" {
			t.Fatalf("spans sent to %s", p)
		}
	default:
		t.Fatal("batched span was not flushed")
	}
}

func TestFailoverTimeoutWarning(t *testing.T) {
	var out bytes.Buffer
	logger := util.NewLogger(util.INFO, util.TextFormat, &out)
	for yaml, warn := range map[string]bool{
		"upstream:\n  servers:\n    - 192.0.2.1:53\n":                         false,
		"upstream:\n  servers:\n    - 192.0.2.1:53\n  failover_timeout: 5s\n": true,
	} {
		cfg, err := config.UnmarshalYAML(yaml)
		if err != nil {
			t.Fatal(err)
		}
		out.Reset()
		logIgnoredUpstreamSettings(cfg.Upstream, logger)
		if got := strings.Contains(out.String(), "upstream.failover_timeout is deprecated"); got != warn {
			t.Errorf("%q: warned = %v, want %v", yaml, got, warn)
		}
	}
	out.Reset()
	logIgnoredUpstreamSettings(config.DefaultConfig().Upstream, logger)
	if out.Len() != 0 {
		t.Errorf("defaults warn: %q", out.String())
	}
}
