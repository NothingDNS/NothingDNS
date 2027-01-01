package main

import (
	"testing"

	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/zone"
)

// F1312: a query for the CNAME below a DNAME was answered with the synthesized
// CNAME and the status of its target, NXDOMAIN if that does not exist.
func TestCNAMEQueryBelowDNAMEDoesNotChaseTarget(t *testing.T) {
	h := newTestHandler()
	addZoneRecords(t, h, "dn.test.", []zone.Record{
		{Name: "dn.test.", TTL: 300, Class: "IN", Type: "SOA", RData: "ns1.dn.test. admin.dn.test. 1 3600 600 86400 300"},
		{Name: "old.dn.test.", TTL: 300, Class: "IN", Type: "DNAME", RData: "new.dn.test."},
		{Name: "ok.new.dn.test.", TTL: 300, Class: "IN", Type: "A", RData: "192.0.2.2"},
	})
	for _, tc := range []struct {
		name  string
		qtype uint16
		rcode uint8
		n     int
	}{
		{"gone.old.dn.test.", protocol.TypeCNAME, protocol.RcodeSuccess, 2},
		{"gone.old.dn.test.", protocol.TypeA, protocol.RcodeNameError, 2},
		{"ok.old.dn.test.", protocol.TypeCNAME, protocol.RcodeSuccess, 2},
		{"ok.old.dn.test.", protocol.TypeA, protocol.RcodeSuccess, 3},
	} {
		w := newCaptureWriter("10.0.0.1", "udp")
		h.ServeDNS(w, newTestQuery(t, tc.name, tc.qtype))
		resp := w.msg
		if resp == nil {
			t.Fatalf("%s: no response", tc.name)
		}
		if resp.Header.Flags.RCODE != tc.rcode || len(resp.Answers) != tc.n {
			t.Errorf("%s %s: rcode %d, %d answers; want %d, %d", tc.name, protocol.TypeString(tc.qtype), resp.Header.Flags.RCODE, len(resp.Answers), tc.rcode, tc.n)
		}
	}
}
