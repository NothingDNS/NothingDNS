package metrics

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// F927: latency_ms is the average of one minute, not of everything since start.
func TestHistoryLatencyIsPerInterval(t *testing.T) {
	m := New(Config{Enabled: true})
	record := func(n int, d time.Duration) {
		for i := 0; i < n; i++ {
			m.RecordQueryLatency("A", d)
		}
		m.recordHistorySnapshot()
	}
	record(1000, 2*time.Millisecond)
	record(10, 500*time.Millisecond)
	record(0, 0)
	record(5, 20*time.Millisecond)

	got := m.GetHistory().LatencyMs // newest first
	want := []int64{20, 0, 500, 2}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("latency_ms = %v, want %v", got, want)
		}
	}
	if snap := m.Snapshot(); snap.AvgUpstreamLatency != 20 {
		t.Fatalf("dashboard latency = %d, want the last minute's 20", snap.AvgUpstreamLatency)
	}
}

// lockProbeWriter fails the test when it is written to while a lock that
// queries need is held.
type lockProbeWriter struct {
	http.ResponseWriter
	t *testing.T
	m *MetricsCollector
}

func (w lockProbeWriter) Write(b []byte) (int, error) {
	if !w.m.latencyMu.TryLock() {
		w.t.Error("latencyMu held while writing to the scraper")
	} else {
		w.m.latencyMu.Unlock()
	}
	if !w.m.mu.TryLock() {
		w.t.Error("mu held while writing to the scraper")
	} else {
		w.m.mu.Unlock()
	}
	return w.ResponseWriter.Write(b)
}

func populated() *MetricsCollector {
	m := New(Config{Enabled: true})
	m.RecordQuery("A")
	m.RecordResponse(0)
	m.RecordUpstreamQuery("192.0.2.53:53")
	m.RecordQueryLatency("A", time.Millisecond)
	return m
}

// F928: a scraper that reads slowly blocked every query, because the output
// was written to it with these locks held.
func TestScrapeDoesNotHoldLocksWhileWriting(t *testing.T) {
	m := populated()
	rec := httptest.NewRecorder()
	m.handleMetrics(lockProbeWriter{rec, t, m}, nil)
	if rec.Body.Len() == 0 {
		t.Fatal("empty scrape")
	}
}
