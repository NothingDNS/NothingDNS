package nothingdns

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestListResponseShape(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		body           string
		nodes, invalid bool
	}{
		{"null", false, false}, {"[]", false, false}, {"[null]", false, true},
		{`{"nodes":null}`, true, false}, {`{"nodes":[]}`, true, false},
		{`{"nodes":[null]}`, true, true}, {"{}", true, true},
	} {
		c := contractClient(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
		})
		var err error
		if tc.nodes {
			_, err = c.Cluster.Nodes(ctx)
		} else {
			_, err = c.Dashboard.Zones(ctx)
		}
		var validation *ErrValidationError
		if (tc.invalid && !errors.As(err, &validation)) || (!tc.invalid && err != nil) {
			t.Errorf("body %q: %v", tc.body, err)
		}
	}
}
