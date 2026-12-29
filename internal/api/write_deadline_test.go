package api

import (
	"bufio"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type deadlineRecorder struct {
	*httptest.ResponseRecorder
	deadline time.Time
	sets     int
	sizes    []int
	unbound  int // writes without a deadline
}

func (r *deadlineRecorder) SetWriteDeadline(t time.Time) error { r.deadline = t; r.sets++; return nil }
func (r *deadlineRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return nil, nil, nil
}
func (r *deadlineRecorder) Write(p []byte) (int, error) {
	r.sizes = append(r.sizes, len(p))
	if r.deadline.IsZero() {
		r.unbound++
	}
	r.deadline = time.Unix(1, 0) // used up: the next write needs its own
	return r.ResponseRecorder.Write(p)
}

// A large response over a slow connection gets the timeout for every part of
// it, not once (F1044).
func TestWriteDeadlineIsPerPart(t *testing.T) {
	rec := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	body := make([]byte, 3*httpWriteChunk+1)
	writeDeadlineMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !rec.deadline.IsZero() {
			t.Error("the handler runs under a write deadline")
		}
		if n, err := w.Write(body); n != len(body) || err != nil {
			t.Errorf("Write = %d, %v", n, err)
		}
	})).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if len(rec.sizes) != 4 || rec.unbound != 0 || rec.Body.Len() != len(body) {
		t.Errorf("parts %v, %d without a deadline, %d bytes", rec.sizes, rec.unbound, rec.Body.Len())
	}
	if time.Until(rec.deadline) <= 0 {
		t.Error("no deadline for what net/http sends after the handler")
	}
}

func TestWriteDeadlineLeavesHijackedConnectionsAlone(t *testing.T) {
	rec := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	writeDeadlineMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, _, err := w.(http.Hijacker).Hijack(); err != nil {
			t.Fatal(err)
		}
		rec.sets = 0
	})).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.sets != 0 {
		t.Error("a deadline was set on a hijacked connection")
	}
}
