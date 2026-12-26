package api

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nothingdns/nothingdns/internal/transfer"
)

// F951: a slave zone that was never transferred, or that is past EXPIRE, is
// not served and must not be listed as "synced". A new slave zone holds an
// empty zone object, which the handler took for transferred data.
func TestHandleSlaveZones_StatusFollowsServing(t *testing.T) {
	now := time.Now()
	newManager := func(dir string) *transfer.SlaveManager {
		sm := transfer.NewSlaveManager(nil)
		sm.SetPersistDir(dir)
		sm.SetClock(func() time.Time { return now }, func(time.Duration, func()) func() bool { return func() bool { return true } })
		if err := sm.AddSlaveZone(transfer.SlaveZoneConfig{ZoneName: "s.test.", Masters: []string{"127.0.0.1:1"}}); err != nil {
			t.Fatal(err)
		}
		sm.Stop() // waits for the refused initial transfer
		return sm
	}
	sm := newManager("")
	s := newTestAPIServerV2(t)
	s.slaveManager = sm
	status := func() string {
		w := httptest.NewRecorder()
		s.handleSlaveZones(w, withAdminCtx(httptest.NewRequest("GET", "/api/v1/zones/transfers", nil)))
		var resp SlaveZonesResponse
		if err := json.NewDecoder(w.Body).Decode(&resp); err != nil || len(resp.SlaveZones) != 1 {
			t.Fatalf("response %+v, err %v", resp, err)
		}
		return resp.SlaveZones[0].Status
	}

	if got := status(); got != "pending" {
		t.Errorf("never transferred: status %q, want pending", got)
	}

	// A second manager starts with data transferred earlier.
	dir := t.TempDir()
	text := "$ORIGIN s.test.\n$TTL 300\n@ IN SOA ns1 h 1 3600 600 86400 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\n"
	if err := os.WriteFile(filepath.Join(dir, "s.test.zone"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	sm = newManager(dir)
	s.slaveManager = sm
	if got := status(); got != "synced" {
		t.Errorf("control, transferred: status %q, want synced", got)
	}
	now = now.Add(48 * time.Hour)
	if got := status(); got != "pending" {
		t.Errorf("expired: status %q, want pending", got)
	}
}
