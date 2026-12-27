package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nothingdns/nothingdns/internal/auth"
	"github.com/nothingdns/nothingdns/internal/cache"
	"github.com/nothingdns/nothingdns/internal/upstream"
)

// Servers from the config file may be private addresses or host names. "remove"
// checked them like "add" does and refused (F982).
func TestRemoveConfiguredUpstream(t *testing.T) {
	const host = "resolver.invalid:53"
	for _, c := range []struct {
		action, server string
		want           int
	}{
		{"remove", "8.8.8.8:53", http.StatusOK}, // control
		{"remove", "10.0.0.1:53", http.StatusOK},
		{"remove", "127.0.0.1:5353", http.StatusOK},
		{"remove", host, http.StatusOK},
		{"remove", "10.0.0.9:53", http.StatusBadRequest}, // not in the pool
		{"add", "10.0.0.9:53", http.StatusBadRequest},    // still refused
	} {
		s, user := newAuthenticatedServer(t, "admin", auth.RoleAdmin)
		client, err := upstream.NewClient(upstream.Config{
			Servers: []string{"8.8.8.8:53", "8.8.4.4:53", "10.0.0.1:53", "127.0.0.1:5353", host}, Strategy: "random", Timeout: time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		s.upstreamClient = client
		req := httptest.NewRequest(http.MethodPut, "/api/v1/upstreams", jsonBody(t, map[string]string{"action": c.action, "server": c.server}))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		s.handleUpstreams(rec, req.WithContext(newAuthenticatedContext(user)))
		if rec.Code != c.want {
			t.Errorf("%s %s\n EXPECTED %d\n ACTUAL   %d %s", c.action, c.server, c.want, rec.Code, rec.Body)
		}
		if err := client.Close(); err != nil {
			t.Error(err)
		}
	}
}

// The state of an unhealthy cluster was left out of the answer (F984).
func TestStatusShowsUnhealthyCluster(t *testing.T) {
	yes, no := true, false
	for _, c := range []struct {
		info ClusterInfo
		want any
	}{
		{ClusterInfo{Enabled: true, Healthy: &yes}, true},
		{ClusterInfo{Enabled: true, Healthy: &no}, false},
		{ClusterInfo{}, nil},
	} {
		b, err := json.Marshal(c.info)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		if m["healthy"] != c.want {
			t.Errorf("EXPECTED healthy %v\n ACTUAL %s", c.want, b)
		}
	}
}

// The settings page always sends the current "enabled" (F983).
func TestCacheConfigWithCacheOff(t *testing.T) {
	s, admin := newCacheConfigServer(t)
	s.cache.UpdateConfig(cache.Config{Capacity: 100, Disabled: true})
	for body, want := range map[string]int{
		`{"enabled":false,"size":200}`: http.StatusOK,
		`{"size":200}`:                 http.StatusOK,
		`{"enabled":true}`:             http.StatusBadRequest,
	} {
		if rec := putCacheConfig(t, s, admin, body); rec.Code != want {
			t.Errorf("%s: EXPECTED %d ACTUAL %d %s", body, want, rec.Code, rec.Body)
		}
	}
	if !s.cache.Disabled() {
		t.Error("a settings change turned the cache on")
	}
}

func jsonBody(t *testing.T, v any) *bytes.Reader {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.NewReader(b)
}
