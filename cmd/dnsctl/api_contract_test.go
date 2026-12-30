package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestRejectAmbiguousWrites(t *testing.T) {
	withAPIMock(t, func(r *http.Request) (*http.Response, error) {
		t.Errorf("unexpected %s %s", r.Method, r.URL)
		return jsonResponse(r, 200, "{}"), nil
	})
	if cmdRecord([]string{"remove", "example.org", "www", "A", "192.0.2.1"}) == nil {
		t.Error("extra data argument silently widened removal to a whole RRset")
	}
	if cmdCache([]string{"flush", ""}) == nil {
		t.Error("explicit empty name accepted for a full flush")
	}
}

func TestDNSSECKeysServerFields(t *testing.T) {
	withAPIMock(t, func(r *http.Request) (*http.Response, error) {
		return jsonResponse(r, 200, `{"zones":[{"zone":"a.","algorithm":13,"keyTag":12345,"isKSK":true,"isZSK":false}]}`), nil
	})
	out := captureStdout(t, func() {
		if err := cmdDNSSECKeys(nil); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(strings.Join(strings.Fields(out), " "), "a. 12345 13 true false") {
		t.Fatal(out)
	}
}

func TestCacheCountersDisplayDecimal(t *testing.T) {
	withAPIMock(t, func(r *http.Request) (*http.Response, error) {
		const cache = `{"hits":1234567,"misses":2000000}`
		if r.URL.Path == "/api/v1/status" {
			return jsonResponse(r, 200, `{"cache":`+cache+`}`), nil
		}
		return jsonResponse(r, 200, cache), nil
	})
	for arg, run := range map[string]func([]string) error{"stats": cmdCache, "status": cmdServer} {
		out := captureStdout(t, func() {
			if err := run([]string{arg}); err != nil {
				t.Fatal(err)
			}
		})
		if !strings.Contains(out, "1234567") || !strings.Contains(out, "2000000") {
			t.Errorf("%s counters lost decimal format: %s", arg, out)
		}
	}
}

func TestRootZoneDefaults(t *testing.T) {
	withAPIMock(t, func(r *http.Request) (*http.Response, error) {
		var req struct {
			Nameservers []string `json:"nameservers"`
			Admin       string   `json:"admin_email"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatal(err)
		}
		if len(req.Nameservers) != 1 || req.Nameservers[0] != "ns1." || req.Admin != "admin." {
			t.Errorf("root defaults: %+v", req)
		}
		return jsonResponse(r, 200, "{}"), nil
	})
	if err := cmdZone([]string{"add", "."}); err != nil {
		t.Fatal(err)
	}
}

func TestStatusRequiresObject(t *testing.T) {
	withAPIMock(t, func(r *http.Request) (*http.Response, error) {
		return jsonResponse(r, 200, "null"), nil
	})
	if err := cmdServer([]string{"status"}); err == nil {
		t.Fatal("null status reported success")
	}
}
