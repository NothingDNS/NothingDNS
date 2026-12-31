package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nothingdns/nothingdns/internal/zone"
)

func TestUnservableNamesAreBadRequests(t *testing.T) {
	s, user := newServerWithAuthAndZones(t)
	if err := s.zoneManager.CreateZone("n.test.", 300, &zone.SOARecord{MName: "ns.x."}, []zone.NSRecord{{NSDName: "ns.x."}}); err != nil {
		t.Fatal(err)
	}
	post := func(path, body string, h http.HandlerFunc) int {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		h(w, r.WithContext(WithUser(r.Context(), user)))
		return w.Code
	}
	for name, want := range map[string]int{"-foo": 400, "a..b": 400, "$ttl": 400, "ok": 201, "@": 201} {
		got := post("/api/v1/zones/n.test/records", `{"name":"`+name+`","type":"A","data":"192.0.2.1"}`,
			func(w http.ResponseWriter, r *http.Request) { s.handleAddRecord(w, r, "n.test.") })
		if got != want {
			t.Errorf("record %s: %d, want %d", name, got, want)
		}
	}
	for name, want := range map[string]int{"-z.test": 400, "a..z.test": 400, "z.test": 201} {
		if got := post("/api/v1/zones", `{"name":"`+name+`","nameservers":["ns.x."],"admin_email":"a@b.test"}`, s.handleCreateZone); got != want {
			t.Errorf("zone %s: %d, want %d", name, got, want)
		}
	}
}
