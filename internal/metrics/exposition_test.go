package metrics

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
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
	m.SetUnsavedZones(func() int { return 0 })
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

// F929: every metric named in the docs and deployment files must be one the
// exporter writes; alerts on any other name never fire.
func TestDocumentedMetricsExist(t *testing.T) {
	rec := httptest.NewRecorder()
	populated().handleMetrics(rec, nil)
	name := regexp.MustCompile(`\bnothingdns_[a-z_]+\b`)
	exported := map[string]bool{}
	for _, n := range name.FindAllString(rec.Body.String(), -1) {
		exported[n] = true
	}

	seen := 0
	for _, root := range []string{"../../docs", "../../deploy"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			switch d.Name() {
			case "CHANGELOG.md", "PRODUCTION_READINESS.md": // name metrics that were removed or renamed
				return nil
			}
			text, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, n := range name.FindAllString(string(text), -1) {
				seen++
				if !exported[n] {
					t.Errorf("%s names %s, which the exporter never writes", path, n)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if seen == 0 {
		t.Fatal("no metric names found; the scan is broken")
	}
}
