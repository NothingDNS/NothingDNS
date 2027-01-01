package server

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/nothingdns/nothingdns/internal/protocol"
)

type idleTestClient struct {
	net.Conn
	t *testing.T
}

func (c idleTestClient) send(name string) {
	c.t.Helper()
	q, err := protocol.NewQuery(1, name, protocol.TypeA)
	if err != nil {
		c.t.Fatal(err)
	}
	buf := make([]byte, 512)
	n, err := q.Pack(buf[2:])
	if err != nil {
		c.t.Fatal(err)
	}
	binary.BigEndian.PutUint16(buf, uint16(n))
	_, _ = c.Write(buf[:n+2])
}

// answered reports whether a response comes before the connection is closed.
func (c idleTestClient) answered() bool {
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return false
	}
	_, err := io.ReadFull(c, make([]byte, binary.BigEndian.Uint16(l[:])))
	return err == nil
}

func testIdleConnections(t *testing.T, limit int, dial func() (net.Conn, error), release chan struct{}) {
	open := func() idleTestClient {
		t.Helper()
		c, err := dial()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return idleTestClient{c, t}
	}
	// The first connection waits for its answer, the others are idle.
	busy := open()
	busy.send("slow.test.")
	idle := make([]idleTestClient, limit-1)
	for i := range idle {
		idle[i] = open()
		idle[i].send("fast.test.")
		if !idle[i].answered() {
			t.Fatalf("connection %d got no answer", i)
		}
	}
	time.Sleep(50 * time.Millisecond) // the server notes the end of the last query

	for i := range 3 {
		next := open()
		next.send("fast.test.")
		if !next.answered() {
			t.Fatalf("connection %d above the limit got no answer", i+1)
		}
		_ = idle[i].SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := idle[i].Read(make([]byte, 1)); err == nil || isTimeout(err) {
			t.Errorf("idle connection %d was not closed: %v", i, err)
		}
	}
	last := idle[len(idle)-1]
	last.send("fast.test.")
	if !last.answered() {
		t.Error("the connection used last was closed")
	}
	close(release)
	if !busy.answered() {
		t.Error("the connection with a waiting query was closed")
	}
}

func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}

func idleTestHandler(release chan struct{}) Handler {
	return HandlerFunc(func(w ResponseWriter, req *protocol.Message) {
		if req.Questions[0].Name.String() == "slow.test." {
			<-release
		}
		_, _ = w.Write(&protocol.Message{Header: protocol.Header{ID: req.Header.ID, Flags: protocol.NewResponseFlags(protocol.RcodeSuccess)}})
	})
}

func TestTCPLimitClosesIdleConnection(t *testing.T) {
	release := make(chan struct{})
	s := NewTCPServer("127.0.0.1:0", idleTestHandler(release))
	if err := s.Listen(); err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.Serve() }()
	t.Cleanup(func() { _ = s.Stop() })
	testIdleConnections(t, TCPMaxConnectionsPerIP, func() (net.Conn, error) { return net.Dial("tcp", s.Addr().String()) }, release)
}

func TestIdleConnsKeepsOthers(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	var tr idleConns
	ip := getIP(a.RemoteAddr())
	if tr.closeOldest(ip) {
		t.Error("closed a connection it does not know")
	}
	dso := []byte{0, 0, protocol.OpcodeDSO << 3}
	tr.begin(a, dso)
	tr.end(a)
	if tr.closeOldest(ip) {
		t.Error("closed a connection with a DSO session")
	}
	tr.begin(b, []byte{0, 0, 1})
	if tr.closeOldest(ip) {
		t.Error("closed a connection with a waiting query")
	}
	tr.end(b)
	if tr.closeOldest("192.0.2.1") {
		t.Error("closed a connection of another address")
	}
	if !tr.closeOldest(ip) {
		t.Error("did not close the idle connection")
	}
	tr.end(b)
	tr.remove(a)
	tr.remove(b)
	if len(tr.conns) != 0 {
		t.Errorf("%d connections left", len(tr.conns))
	}
}

func TestTLSLimitClosesIdleConnection(t *testing.T) {
	release := make(chan struct{})
	s := NewTLSServer("127.0.0.1:0", idleTestHandler(release), &tls.Config{Certificates: []tls.Certificate{generateTestTLSCert(t)}})
	if err := s.Listen(); err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.Serve() }()
	t.Cleanup(func() { _ = s.Stop() })
	testIdleConnections(t, TLSMaxConnectionsPerIP, func() (net.Conn, error) {
		return tls.Dial("tcp", s.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	}, release)
}
