package server

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nothingdns/nothingdns/internal/protocol"
)

func sendStreamQuery(t *testing.T, conn net.Conn, id uint16, name string, qtype uint16) {
	t.Helper()
	q, err := protocol.NewQuery(id, name, qtype)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 514)
	n, err := q.Pack(buf[2:])
	if err != nil {
		t.Fatal(err)
	}
	binary.BigEndian.PutUint16(buf, uint16(n))
	if _, err := conn.Write(buf[:n+2]); err != nil {
		t.Fatal(err)
	}
}

func readStreamID(conn net.Conn, wait time.Duration) (uint16, error) {
	if err := conn.SetReadDeadline(time.Now().Add(wait)); err != nil {
		return 0, err
	}
	var l [2]byte
	if _, err := io.ReadFull(conn, l[:]); err != nil {
		return 0, err
	}
	msg := make([]byte, binary.BigEndian.Uint16(l[:]))
	if _, err := io.ReadFull(conn, msg); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(msg), nil
}

func emptyAnswer(req *protocol.Message) *protocol.Message {
	return &protocol.Message{
		Header:    protocol.Header{ID: req.Header.ID, Flags: protocol.NewResponseFlags(protocol.RcodeSuccess)},
		Questions: req.Questions,
	}
}

// dialStreamServer starts a TCP or DoT server for h and connects to it.
func dialStreamServer(t *testing.T, transport string, h Handler) net.Conn {
	t.Helper()
	type streamServer interface {
		Listen() error
		Serve() error
		Stop() error
		Addr() net.Addr
	}
	var srv streamServer = NewTCPServer("127.0.0.1:0", h)
	if transport == "dot" {
		srv = NewTLSServer("127.0.0.1:0", h, &tls.Config{Certificates: []tls.Certificate{generateTestTLSCert2(t)}})
	}
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Serve() }()
	t.Cleanup(func() { _ = srv.Stop(); <-done })

	var conn net.Conn
	var err error
	if transport == "dot" {
		conn, err = tls.Dial("tcp", srv.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	} else {
		conn, err = net.Dial("tcp", srv.Addr().String())
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// A query that waits for another server must not hold back the answers to the
// queries behind it on the same connection (RFC 7766 §6.2.1.1, RFC 7858 §3.3;
// F1036). Stub resolvers send everything over one DoT connection.
func TestPipelinedQueriesDoNotWaitForEachOther(t *testing.T) {
	for _, transport := range []string{"tcp", "dot"} {
		t.Run(transport, func(t *testing.T) {
			release := make(chan struct{})
			var once sync.Once
			free := func() { once.Do(func() { close(release) }) }
			conn := dialStreamServer(t, transport, HandlerFunc(func(w ResponseWriter, req *protocol.Message) {
				if strings.HasPrefix(req.Questions[0].Name.String(), "slow.") {
					<-release
				}
				_, _ = w.Write(emptyAnswer(req))
			}))
			t.Cleanup(free) // before the server stops, which waits for the handler

			sendStreamQuery(t, conn, 1, "slow.example.", protocol.TypeA)
			sendStreamQuery(t, conn, 2, "fast.example.", protocol.TypeA)
			if id, err := readStreamID(conn, 3*time.Second); err != nil || id != 2 {
				t.Fatalf("first answer: id %d, err %v; want id 2 while query 1 waits", id, err)
			}
			free()
			if id, err := readStreamID(conn, 3*time.Second); err != nil || id != 1 {
				t.Fatalf("second answer: id %d, err %v; want id 1", id, err)
			}
		})
	}
}

// AXFR and IXFR answers are several messages; any other query gets one (F1039).
func TestTransferOverDoTSendsEveryMessage(t *testing.T) {
	conn := dialStreamServer(t, "dot", HandlerFunc(func(w ResponseWriter, req *protocol.Message) {
		for range 3 {
			_, _ = w.Write(emptyAnswer(req))
		}
	}))
	sendStreamQuery(t, conn, 1, "example.", protocol.TypeA)
	if id, err := readStreamID(conn, 3*time.Second); err != nil || id != 1 {
		t.Fatalf("A: id %d, err %v", id, err)
	}
	for i, qtype := range []uint16{protocol.TypeAXFR, protocol.TypeIXFR} {
		want := uint16(i + 2)
		sendStreamQuery(t, conn, want, "example.", qtype)
		for n := range 3 {
			if id, err := readStreamID(conn, 3*time.Second); err != nil || id != want {
				t.Fatalf("type %d, message %d: id %d, err %v; want id %d", qtype, n+1, id, err, want)
			}
		}
	}
}

// tornConn accepts limit bytes and then times out, once.
type tornConn struct {
	net.Conn
	limit  int
	got    int
	closed bool
}

func (c *tornConn) SetWriteDeadline(time.Time) error { return nil }
func (c *tornConn) Close() error                     { c.closed = true; return nil }
func (c *tornConn) Write(p []byte) (int, error) {
	if c.closed {
		return 0, net.ErrClosed
	}
	if c.limit > 0 && len(p) > c.limit {
		n := c.limit
		c.got += n
		c.limit = 0
		return n, os.ErrDeadlineExceeded
	}
	c.got += len(p)
	return len(p), nil
}

// After a frame that was written in part, the client would take the next
// answer for the rest of it, so the connection has to end (F1038).
func TestTCPPartialWriteEndsTheConnection(t *testing.T) {
	q, err := protocol.NewQuery(1, "example.", protocol.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	whole := &tornConn{}
	w := &tcpResponseWriter{conn: whole, maxSize: TCPMaxMessageSize, writeMu: &mu}
	for range 2 {
		if _, err := w.Write(emptyAnswer(q)); err != nil {
			t.Fatal(err)
		}
	}
	if whole.closed {
		t.Fatal("connection closed after complete writes")
	}

	torn := &tornConn{limit: 5}
	w = &tcpResponseWriter{conn: torn, maxSize: TCPMaxMessageSize, writeMu: &mu}
	if _, err := w.Write(emptyAnswer(q)); err == nil {
		t.Fatal("partial write reported as success")
	}
	_, err = w.Write(emptyAnswer(q))
	if err == nil || torn.got != 5 {
		t.Fatalf("second answer after a partial frame: err %v, %d bytes on the wire; want an error and 5", err, torn.got)
	}
}
