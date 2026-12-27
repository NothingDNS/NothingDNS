package quic

import (
	"context"
	"encoding/binary"
	"io"
	"testing"
	"time"
)

// startEchoDoQ serves the query back. When finSent is not nil, the answer
// waits for it, so a test decides whether the FIN arrives before the answer.
func startEchoDoQ(t *testing.T, received chan<- struct{}, finSent <-chan struct{}) string {
	t.Helper()
	srv := NewDoQServer("127.0.0.1:0", DoQHandlerFunc(func(s *Stream, q []byte) {
		received <- struct{}{}
		if finSent != nil {
			<-finSent
		}
		_, _ = s.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...))
	}), generateTestTLS(t))
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve() }()
	t.Cleanup(func() { _ = srv.Stop() })
	return srv.Addr().String()
}

// A connection serves any number of queries, whenever the client's FIN
// arrives: every finished query gives its stream credit back (F936).
func TestDoQConnectionServesMoreQueriesThanStreamLimit(t *testing.T) {
	const queries = 2*DoQMaxStreamsPerConnection + 10
	for _, tc := range []struct {
		name      string
		finBefore bool // with the query
		finAfter  bool // after the answer; else between query and answer
	}{
		{"FIN with the query", true, false},
		{"FIN after the query", false, false},
		{"FIN after the answer", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			received := make(chan struct{}, 1)
			var finSent chan struct{}
			if !tc.finBefore && !tc.finAfter {
				finSent = make(chan struct{}, 1)
			}
			c := dialDoQTest(t, startEchoDoQ(t, received, finSent))
			for i := range queries {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				st, err := c.OpenStreamSync(ctx)
				cancel()
				if err != nil {
					t.Fatalf("query %d: no stream: %v", i, err)
				}
				if _, err := st.Write([]byte{0, 3, 'a', 'b', 'c'}); err != nil {
					t.Fatal(err)
				}
				if tc.finBefore {
					_ = st.Close()
				}
				<-received
				if finSent != nil {
					_ = st.Close()
					finSent <- struct{}{}
				}
				answer, err := io.ReadAll(st)
				if err != nil || string(answer) != "\x00\x03abc" {
					t.Fatalf("query %d: answer %q, %v", i, answer, err)
				}
				if tc.finAfter {
					if err := st.Close(); err != nil {
						t.Fatalf("query %d: close: %v", i, err)
					}
				}
			}
		})
	}
}

// A client whose FIN is still on its way when the answer is ready must be able
// to close its stream: asking it to stop sending made that fail, and with it
// the query (F960).
func TestDoQAnswerDoesNotCancelTheClientsFIN(t *testing.T) {
	received := make(chan struct{}, 1)
	c := dialDoQTest(t, startEchoDoQ(t, received, nil))
	st, err := c.OpenStreamSync(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write([]byte{0, 3, 'a', 'b', 'c'}); err != nil {
		t.Fatal(err)
	}
	<-received
	select {
	case <-st.Context().Done():
		t.Fatalf("EXPECTED an open stream, ACTUAL %v", context.Cause(st.Context()))
	case <-time.After(200 * time.Millisecond):
	}
	if err := st.Close(); err != nil {
		t.Fatalf("EXPECTED a clean close, ACTUAL %v", err)
	}
	if answer, err := io.ReadAll(st); err != nil || string(answer) != "\x00\x03abc" {
		t.Fatalf("answer %q, %v", answer, err)
	}
}

// A client that never sends its FIN gets the stream released all the same.
func TestDoQReleasesStreamWithoutFIN(t *testing.T) {
	received := make(chan struct{}, 1)
	c := dialDoQTest(t, startEchoDoQ(t, received, nil))
	st, err := c.OpenStreamSync(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write([]byte{0, 3, 'a', 'b', 'c'}); err != nil {
		t.Fatal(err)
	}
	<-received
	select {
	case <-st.Context().Done():
	case <-time.After(5 * time.Second):
		t.Fatal("EXPECTED the server to release the stream, ACTUAL still open")
	}
}

// DoQ uses bidirectional streams only (F937).
func TestDoQRefusesUnidirectionalStreams(t *testing.T) {
	c := dialDoQTest(t, startEchoDoQ(t, make(chan struct{}, 1), nil))
	if _, err := c.OpenUniStream(); err == nil {
		t.Fatal("client could open a unidirectional stream")
	}
}
