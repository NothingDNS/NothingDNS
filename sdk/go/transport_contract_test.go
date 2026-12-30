package nothingdns

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"
)

type contractRoundTrip func(*http.Request) (*http.Response, error)

func (fn contractRoundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return fn(req) }
func contractClient(fn contractRoundTrip) *Client {
	return NewClient("http://example.test", "", 0, &http.Client{Transport: fn}, nil)
}
func TestPTRBulkDefaultsToPreview(t *testing.T) {
	apply := false
	for _, opts := range []*PTRBulkOptions{nil, {}, {Preview: &apply}} {
		c := contractClient(func(req *http.Request) (*http.Response, error) {
			var payload struct{ Preview bool }
			if err := json.NewDecoder(req.Body).Decode(&payload); err != nil {
				t.Fatal(err)
			}
			if payload.Preview != (opts == nil || opts.Preview == nil) {
				t.Errorf("opts %+v sent preview=%v", opts, payload.Preview)
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("{}"))}, nil
		})
		if _, err := c.Zones.PTRBulk(context.Background(), "2.0.192.in-addr.arpa", "192.0.2.0/24", "[A]-[B]-[C]-[D].example.", opts); err != nil {
			t.Fatal(err)
		}
	}
}

type shortBody struct{}

func (shortBody) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
func TestTransportBoundaries(t *testing.T) {
	for _, s := range []string{"", "null"} {
		c := contractClient(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(s))}, nil
		})
		var validation *ErrValidationError
		if _, e := c.Health(context.Background()); !errors.As(e, &validation) {
			t.Errorf("health accepted %q", s)
		}
	}
	c := contractClient(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 503, Body: io.NopCloser(shortBody{})}, nil
	})
	var api *ErrAPIError
	if _, e := c.Ready(context.Background()); !errors.As(e, &api) || api.StatusCode != 503 {
		t.Errorf("lost status: %v", e)
	}
	if !utf8.ValidString(apiError(502, []byte(strings.Repeat("x", 499)+"ğ")).Error()) {
		t.Error("cut UTF-8 character")
	}
	if q := buildQuery(map[string]any{"n": int32(42)}); q != "?n=42" {
		t.Error(q)
	}
}
