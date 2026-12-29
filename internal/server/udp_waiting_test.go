package server

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/nothingdns/nothingdns/internal/protocol"
)

// F1030: queries that waited for a silent server kept all workers, so nobody
// got an answer, not even from local zones.
func TestUDPServer_WaitingQueriesDoNotStarveOthers(t *testing.T) {
	release, blocked := make(chan struct{}), make(chan struct{}, 64)
	handler := HandlerFunc(func(w ResponseWriter, req *protocol.Message) {
		if strings.HasPrefix(req.Questions[0].Name.String(), "slow") {
			blocked <- struct{}{}
			<-release
		}
		_, _ = w.Write(&protocol.Message{Header: protocol.Header{ID: req.Header.ID, Flags: protocol.NewResponseFlags(protocol.RcodeSuccess)}})
	})
	s := NewUDPServerWithWorkers("127.0.0.1:0", handler, 2)
	if err := s.Listen(); err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- s.Serve() }()

	c, err := net.Dial("udp", s.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ask := func(id uint16, name string) {
		q, err := protocol.NewQuery(id, name, protocol.TypeA)
		if err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 512)
		n, err := q.Pack(buf)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write(buf[:n]); err != nil {
			t.Fatal(err)
		}
	}
	// More than the workers, and than workers and queue together.
	const slow = 20
	for i := range slow {
		ask(uint16(i), "slow.example.")
	}
	ask(1000, "fast.example.")
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	reply := make([]byte, 512)
	n, err := c.Read(reply)
	if err != nil {
		t.Errorf("the fast query got no answer while %d others waited: %v", slow, err)
	} else if msg, err := protocol.UnpackMessage(reply[:n]); err != nil || msg.Header.ID != 1000 {
		t.Errorf("unexpected answer %v, %v", msg, err)
	}
	if err == nil {
		for range slow {
			<-blocked
		}
	}
	close(release)

	// The extra workers end when the queue is empty.
	for deadline := time.Now().Add(10 * time.Second); s.extra.Load() != 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d extra workers are left", s.extra.Load())
		}
	}
	_ = s.Stop()
	<-served
}
