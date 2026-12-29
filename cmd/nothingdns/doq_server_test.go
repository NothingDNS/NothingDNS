package main

import (
	"context"
	"crypto/tls"
	"io"
	"testing"
	"time"

	quicgo "github.com/quic-go/quic-go"

	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/quic"
)

// DoQ answers what TCP answers: a message without a question gets FORMERR
// (F1052), and zone transfers work for the clients of transfer.allow_list only
// (RFC 9250 §5.7, F1054).
func TestDoQAnswersLikeTCP(t *testing.T) {
	axfr := newTestQuery(t, "example.com.", protocol.TypeAXFR)
	buf := make([]byte, axfr.WireLength())
	n, err := axfr.Pack(buf)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, allow string
		query       []byte
		rcode       uint8
		answers     int
	}{
		{"no question", "127.0.0.1/32", []byte{0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0}, protocol.RcodeFormatError, 0},
		{"AXFR, client not allowed", "10.0.0.0/8", buf[:n], protocol.RcodeRefused, 0},
		{"AXFR, client allowed", "127.0.0.1/32", buf[:n], protocol.RcodeSuccess, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := askDoQ(t, newTransferTestHandler(tc.allow), tc.query)
			if m.Header.Flags.RCODE != tc.rcode || len(m.Answers) != tc.answers {
				t.Errorf("EXPECTED rcode %d with %d records, ACTUAL rcode %d with %d",
					tc.rcode, tc.answers, m.Header.Flags.RCODE, len(m.Answers))
			}
		})
	}
}

// askDoQ sends q to a DoQ server with the handler h and returns its answer.
func askDoQ(t *testing.T, h *integratedHandler, q []byte) *protocol.Message {
	t.Helper()
	certFile, keyFile := generateSelfSignedCert(t)
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	srv := quic.NewDoQServer("127.0.0.1:0", &doqHandlerAdapter{handler: h},
		&tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"doq"}, MinVersion: tls.VersionTLS13})
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve() }()
	t.Cleanup(func() { _ = srv.Stop() })

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, err := quicgo.DialAddr(ctx, srv.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"doq"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.CloseWithError(0, "") }()
	st, err := c.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write(append([]byte{byte(len(q) >> 8), byte(len(q))}, q...)); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	_ = st.SetReadDeadline(time.Now().Add(10 * time.Second))
	b, err := io.ReadAll(st)
	if err != nil || len(b) < 14 {
		t.Fatalf("EXPECTED an answer, ACTUAL %d bytes, %v", len(b), err)
	}
	m, err := protocol.UnpackMessage(b[2:])
	if err != nil {
		t.Fatal(err)
	}
	return m
}
