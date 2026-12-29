package main

import (
	"crypto/tls"
	"net"
	"testing"
	"time"
)

// Zone transfers over TLS need the ALPN token "dot" (RFC 9103 §7.1): dig
// refuses them without it. Clients that offer something else, or nothing,
// must keep working (F1040).
func TestDoTSelectsALPNWhenOffered(t *testing.T) {
	cert, key := generateSelfSignedCert(t)
	cfg, err := buildTLSConfig(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		offer []string
		want  string
	}{
		{"nothing offered", nil, ""},
		{"another protocol", []string{"dns"}, ""},
		{"dot", []string{"dot"}, "dot"},
		{"dot among others", []string{"x", "dot"}, "dot"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				if conn, err := ln.Accept(); err == nil {
					_ = conn.(*tls.Conn).Handshake()
					_ = conn.Close()
				}
			}()
			client, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", ln.Addr().String(),
				&tls.Config{InsecureSkipVerify: true, NextProtos: tc.offer})
			if err != nil {
				t.Fatalf("handshake: %v", err)
			}
			defer client.Close()
			if got := client.ConnectionState().NegotiatedProtocol; got != tc.want {
				t.Errorf("negotiated %q, want %q", got, tc.want)
			}
		})
	}
}
