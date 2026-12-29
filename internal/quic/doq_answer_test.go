package quic

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// startDoQTest serves handler; setup may change the server before it starts.
func startDoQTest(t *testing.T, handler DoQHandlerFunc, setup func(*DoQServer)) (*DoQServer, string) {
	t.Helper()
	srv := NewDoQServer("127.0.0.1:0", handler, generateTestTLS(t))
	if setup != nil {
		setup(srv)
	}
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve() }()
	t.Cleanup(func() { _ = srv.Stop() })
	return srv, srv.Addr().String()
}

// askDoQTest sends q on a stream of its own and reads the answer to its end.
func askDoQTest(t *testing.T, c *quic.Conn, q string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	st, err := c.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write(append([]byte{0, byte(len(q))}, q...)); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	_ = st.SetReadDeadline(time.Now().Add(10 * time.Second))
	b, err := io.ReadAll(st)
	return string(b), err
}

// A stream without a complete answer must not end like an answered one: it is
// reset with DOQ_INTERNAL_ERROR, and the connection goes on (F1050).
func TestDoQStreamWithoutAnswerIsReset(t *testing.T) {
	_, addr := startDoQTest(t, func(s *Stream, q []byte) {
		switch string(q) {
		case "panic":
			panic("test")
		case "partial": // the second write fails
			_, _ = s.Write([]byte("\x00\x09par"))
			s.writeTimeout = -time.Second
			_, _ = s.Write([]byte("tial"))
		case "answer":
			_, _ = s.Write([]byte("\x00\x02ok"))
		}
	}, nil)
	c := dialDoQTest(t, addr)
	for _, q := range []string{"answer", "nothing", "partial", "panic", "answer"} {
		b, err := askDoQTest(t, c, q)
		if q == "answer" {
			if err != nil || b != "\x00\x02ok" {
				t.Fatalf("answer: %q, %v", b, err)
			}
			continue
		}
		var se *quic.StreamError
		if !errors.As(err, &se) || !se.Remote || se.ErrorCode != 0x1 {
			t.Errorf("%s: EXPECTED a reset with code 1, ACTUAL %q, %v", q, b, err)
		}
	}
}

// The time a handler takes does not count against the time to write (F1051).
func TestDoQWriteTimeoutStartsWithTheWrite(t *testing.T) {
	const timeout = 300 * time.Millisecond
	_, addr := startDoQTest(t, func(s *Stream, _ []byte) {
		time.Sleep(2 * timeout)
		_, _ = s.Write([]byte("\x00\x02ok"))
	}, func(srv *DoQServer) { srv.writeTimeout = timeout })
	if b, err := askDoQTest(t, dialDoQTest(t, addr), "x"); err != nil || b != "\x00\x02ok" {
		t.Fatalf("EXPECTED the answer, ACTUAL %q, %v", b, err)
	}
}

// Stop does not wait for queries nobody can get the answer to (F1053).
func TestDoQStopDoesNotWaitForHandlers(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	srv, addr := startDoQTest(t, func(*Stream, []byte) {
		close(started)
		<-release
	}, nil)
	defer close(release) // before the Stop of the cleanup
	c := dialDoQTest(t, addr)
	st, err := c.OpenStreamSync(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write([]byte{0, 1, 'x'}); err != nil {
		t.Fatal(err)
	}
	<-started
	stopped := make(chan struct{})
	go func() { _ = srv.Stop(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("EXPECTED Stop to return, ACTUAL it waits for the handler")
	}
}
