package api

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/nothingdns/nothingdns/internal/auth"
	"github.com/nothingdns/nothingdns/internal/zone"
)

// A zone whose file could not be removed stays in service, but the answer was
// 404, which a client reads as already deleted (F1017).
func TestDeleteZoneFailureIsNot404(t *testing.T) {
	s, user := newAuthenticatedServer(t, "admin", auth.RoleAdmin)
	dir := t.TempDir()
	s.zoneManager = zone.NewManager()
	s.zoneManager.SetZoneDir(dir)
	// A directory that is not empty in place of the file: os.Remove fails for root too.
	path := filepath.Join(dir, "stuck.example.zone")
	if err := os.MkdirAll(filepath.Join(path, "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	s.zoneManager.LoadZone(zone.NewZone("stuck.example."), path)
	s.zoneManager.LoadZone(zone.NewZone("ok.example."), "")
	for _, c := range []struct {
		name string
		want int
	}{{"ok.example.", http.StatusOK} /* control */, {"absent.example.", http.StatusNotFound} /* control */, {"stuck.example.", http.StatusInternalServerError}} {
		req := httptest.NewRequest(http.MethodDelete, "/api/v1/zones/"+c.name, http.NoBody)
		rec := httptest.NewRecorder()
		s.handleZoneActions(rec, req.WithContext(newAuthenticatedContext(user)))
		if rec.Code != c.want {
			t.Errorf("DELETE %s: EXPECTED %d ACTUAL %d %s", c.name, c.want, rec.Code, rec.Body)
		}
	}
	if _, ok := s.zoneManager.Get("stuck.example."); !ok {
		t.Error("stuck.example. is no longer served")
	}
}
