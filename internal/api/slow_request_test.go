package api

import (
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/nothingdns/nothingdns/internal/config"
	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/server"
)

// The write timeout is for a client that does not read, not for the time a
// request takes: DoH clients got a broken connection instead of SERVFAIL when
// the upstream server was silent, and so did the client of a long reload that
// was applied (F1043).
func TestRequestLongerThanWriteTimeoutIsAnswered(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0") // finds a free port
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	slow := server.HandlerFunc(func(w server.ResponseWriter, req *protocol.Message) {
		if req.Questions[0].QType == protocol.TypeAAAA {
			time.Sleep(10500 * time.Millisecond)
		}
		_, _ = w.Write(&protocol.Message{
			Header:    protocol.Header{ID: req.Header.ID, Flags: protocol.NewResponseFlags(protocol.RcodeServerFailure)},
			Questions: req.Questions,
		})
	})
	s := NewServer(config.HTTPConfig{Enabled: true, Bind: addr, DoHEnabled: true, DoHPath: "/dns-query"}, nil, nil, nil, slow, nil, nil)
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Stop() })
	client := &http.Client{Timeout: 30 * time.Second}
	for _, qtype := range []string{"A", "AAAA", "A"} { // the last one on a reused connection
		resp, err := client.Get("http://" + addr + "/dns-query?name=example.&type=" + qtype)
		if err != nil {
			t.Fatalf("%s: no response: %v", qtype, err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: HTTP %d, %s, %v", qtype, resp.StatusCode, body, err)
		}
	}
}
