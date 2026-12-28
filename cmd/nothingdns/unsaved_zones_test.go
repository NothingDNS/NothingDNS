package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nothingdns/nothingdns/internal/util"
	"github.com/nothingdns/nothingdns/internal/zone"
)

// A zone change that could not be written is written once the disk works again,
// without another change to the zone (F1021).
func TestRetryUnsavedZones(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "zones")
	if err := os.WriteFile(dir, nil, 0o600); err != nil { // a file in its place: no write works
		t.Fatal(err)
	}
	m := zone.NewManager()
	z := zone.NewZone("a.example.")
	z.SOA = &zone.SOARecord{MName: "ns.a.example.", RName: "h.a.example.", Serial: 1, TTL: 60}
	path := filepath.Join(dir, "a.zone")
	m.LoadZone(z, path)
	if err := m.AddRecord("a.example.", zone.Record{Name: "x.a.example.", Type: "A", TTL: 60, RData: "192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	if len(m.Unsaved()) != 1 {
		t.Fatal("control: EXPECTED the zone unsaved")
	}

	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		retryUnsavedZones(m, stop, 5*time.Millisecond, util.NewLogger(util.ERROR, util.TextFormat, nil))
	}()
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(20 * time.Second); len(m.Unsaved()) != 0 && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	close(stop)
	<-done
	if _, err := os.Stat(path); err != nil || len(m.Unsaved()) != 0 {
		t.Errorf("EXPECTED the file written ACTUAL %v, unsaved %v", err, m.Unsaved())
	}
}
