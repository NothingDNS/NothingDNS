package upstream

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
)

// startLaggingTCPServer answers DNS over TCP. On its first connection every
// reply is one query behind: the first query gets a reply with a wrong ID, the
// second gets the reply to the first, and so on. Later connections are in step.
func startLaggingTCPServer(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })

	serve := func(c net.Conn, lagging bool) {
		defer c.Close()
		var previous []byte
		for {
			frame := make([]byte, 2)
			if _, err := io.ReadFull(c, frame); err != nil {
				return
			}
			body := make([]byte, binary.BigEndian.Uint16(frame))
			if _, err := io.ReadFull(c, body); err != nil {
				return
			}
			body[2] |= 0x80 // QR
			reply := append(frame, body...)
			if lagging {
				if previous == nil {
					previous = append([]byte(nil), reply...)
					previous[2] ^= 0xff // another ID
				}
				reply, previous = previous, reply
			}
			if _, err := c.Write(reply); err != nil {
				return
			}
		}
	}
	go func() {
		for lagging := true; ; lagging = false {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go serve(c, lagging)
		}
	}()
	return l.Addr().String()
}

// F923: a connection that delivered a reply to another query went back to the
// pool. Its stream was one reply behind, so every later query on it failed too
// and the working upstream was marked unhealthy.
func TestTCPConnectionWithMismatchedReplyIsNotReused(t *testing.T) {
	c := newFailoverTestClient(t, "random", startLaggingTCPServer(t))
	server := c.servers[0]
	buf := make([]byte, 65535)

	if _, err := c.queryTCPBuf(server, newTestQuery2(1), buf); err == nil {
		t.Fatal("a reply with another ID was accepted")
	}
	for id := uint16(2); id <= 5; id++ {
		if _, err := c.queryTCPBuf(server, newTestQuery2(id), buf); err != nil {
			t.Fatalf("query %d failed after an earlier mismatched reply: %v", id, err)
		}
	}
	pool := c.tcpConnPools[server.Address]
	if pool.active != 1 || len(pool.idle) != 1 {
		t.Fatalf("pool active=%d idle=%d, want the one good connection", pool.active, len(pool.idle))
	}
}
