package api

import (
	"fmt"
	"github.com/nothingdns/nothingdns/internal/auth"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/nothingdns/nothingdns/internal/zone"
)

// The list came in the random order of a Go map, and with more zones than fit,
// each request returned different ones (F1013).
func TestZoneListIsSorted(t *testing.T) {
	for _, n := range []int{50, ZoneListMaxResults + 50} {
		m := zone.NewManager()
		var want []string
		for i := range n {
			name := fmt.Sprintf("z%05d.example.", i)
			m.LoadZone(zone.NewZone(name), "")
			want = append(want, name)
		}
		resp := NewZoneService(m).ListZones()
		var got []string
		for _, z := range resp.Zones {
			got = append(got, z.Name)
		}
		if !slices.Equal(got, want[:min(n, ZoneListMaxResults)]) || resp.Total != n || resp.Truncated != (n > ZoneListMaxResults) {
			t.Errorf("%d zones\n EXPECTED the first %d by name\n ACTUAL   %d, starting with %v, total %d, truncated %v", n, min(n, ZoneListMaxResults), len(got), got[:min(3, len(got))], resp.Total, resp.Truncated)
		}
	}
}

// Some endpoints knew a zone only by its stored spelling, and a record added
// without the final dot missed the zone's default TTL (F1014).
func TestZonePathSpelling(t *testing.T) {
	for _, name := range []string{"example.com." /* control */, "example.com", "EXAMPLE.com"} {
		s, user := newAuthenticatedServer(t, "admin", auth.RoleAdmin)
		s.zoneManager = zone.NewManager()
		z := zone.NewZone("example.com.")
		z.DefaultTTL = 77
		s.zoneManager.LoadZone(z, "")
		do := func(method, path, body string) int {
			req := httptest.NewRequest(method, "/api/v1/zones/"+name+path, strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			s.handleZoneActions(rec, req.WithContext(newAuthenticatedContext(user)))
			return rec.Code
		}
		if got := do(http.MethodGet, "", ""); got != http.StatusOK {
			t.Errorf("GET %s: EXPECTED 200 ACTUAL %d", name, got)
		}
		if got := do(http.MethodPost, "/records", `{"name":"www","type":"A","data":"192.0.2.1"}`); got != http.StatusCreated {
			t.Errorf("add to %s: EXPECTED 201 ACTUAL %d", name, got)
		}
		if r := z.Records["www.example.com."]; len(r) != 1 || r[0].TTL != 77 {
			t.Errorf("add to %s: EXPECTED one record with TTL 77 ACTUAL %+v", name, r)
		}
	}
}
