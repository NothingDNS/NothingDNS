package doh

import (
	"strings"
	"testing"
	"time"

	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/server"
)

// A query that waits for another server must not hold back the answers to the
// queries behind it on the same WebSocket (F1037).
func TestDoWSQueriesDoNotWaitForEachOther(t *testing.T) {
	release := make(chan struct{})
	c := dialDoWS(t, NewWSHandler(server.HandlerFunc(func(w server.ResponseWriter, req *protocol.Message) {
		if strings.HasPrefix(req.Questions[0].Name.String(), "slow.") {
			<-release
		}
		_, _ = w.Write(&protocol.Message{
			Header:    protocol.Header{Flags: protocol.NewResponseFlags(protocol.RcodeSuccess)},
			Questions: req.Questions,
		})
	}), nil))
	for i, name := range []string{"slow.example.", "fast.example."} {
		q, err := protocol.NewQuery(uint16(i+1), name, protocol.TypeA)
		if err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, q.WireLength())
		n, err := q.Pack(buf)
		if err != nil {
			t.Fatal(err)
		}
		c.writeMaskedFrame(2, buf[:n])
	}
	read := func() uint16 {
		t.Helper()
		if err := c.conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		_, payload, err := c.readServerFrame()
		if err != nil {
			return 0
		}
		return uint16(payload[0])<<8 | uint16(payload[1])
	}
	first := read()
	close(release)
	if first != 2 {
		t.Fatalf("first answer has id %d, want 2 while query 1 waits", first)
	}
	if id := read(); id != 1 {
		t.Fatalf("second answer has id %d, want 1", id)
	}
}
