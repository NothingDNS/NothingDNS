package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/zone"
)

// A name in a secondary zone that has no data (never transferred, or expired)
// was answered from the parent zone, or sent to the upstream servers. RFC 8914
// §4.25 describes the case: the server cannot answer for a zone it is
// configured to support (F1015).
func TestUnservedSecondaryZone(t *testing.T) {
	parent, err := zone.ParseFile("parent.zone", strings.NewReader(`$ORIGIN example.com.
$TTL 60
@ IN SOA ns1 admin 1 3600 600 86400 60
@ IN NS ns1
ns1 IN A 192.0.2.53
www IN A 192.0.2.1
alias IN CNAME www.corp
* IN A 198.51.100.66
`))
	if err != nil {
		t.Fatal(err)
	}
	h := newNotifyIntakeSlave(t, fmt.Sprintf("storage:\n  data_dir: %s\nslave_zones:\n  - zone_name: corp.example.com.\n    masters: [\"%s\"]\n  - zone_name: other.example.\n    masters: [\"%s\"]\n",
		t.TempDir(), ephemeralPort(t), ephemeralPort(t)), map[string]*zone.Zone{"example.com.": parent})
	h.config.Resolution.AuthoritativeOnly = true // otherwise forwarded: REFUSED stands for "left this server"
	h.RebuildZoneTree()

	for _, c := range []struct{ name, qname, want string }{
		{"control: parent's own name", "www.example.com.", "rcode=NOERROR aa=true 192.0.2.1"},
		{"control: name in no zone", "www.elsewhere.example.", "rcode=REFUSED aa=false"},
		{"below a hosted parent", "www.corp.example.com.", "rcode=SERVFAIL aa=false"},
		{"apex", "corp.example.com.", "rcode=SERVFAIL aa=false"},
		{"no parent here", "www.other.example.", "rcode=SERVFAIL aa=false"},
		{"alias into the zone", "alias.example.com.", "rcode=NOERROR aa=true www.corp.example.com."},
	} {
		if got := slaveServingAnswer(h, c.qname); got != c.want {
			t.Errorf("%s: %s A\n EXPECTED %s\n ACTUAL   %s", c.name, c.qname, c.want, got)
		}
	}

	// The other query types take the same way, ANY has a stage of its own.
	for _, qtype := range []uint16{protocol.TypeANY, protocol.TypeSOA, protocol.TypeNS, protocol.TypeDS} {
		w := newCaptureWriter("127.0.0.1", "tcp")
		q, _ := protocol.NewQuery(7, "www.corp.example.com.", qtype)
		h.ServeDNS(w, q)
		if w.msg == nil || w.msg.Header.Flags.RCODE != protocol.RcodeServerFailure {
			t.Errorf("type %d below a hosted parent: EXPECTED SERVFAIL ACTUAL %+v", qtype, w.msg)
		}
	}

	// DS at the zone's apex is the parent's data.
	w := newCaptureWriter("127.0.0.1", "udp")
	q, _ := protocol.NewQuery(7, "corp.example.com.", protocol.TypeDS)
	h.ServeDNS(w, q)
	if w.msg == nil || w.msg.Header.Flags.RCODE == protocol.RcodeServerFailure || !w.msg.Header.Flags.AA {
		t.Errorf("DS at the apex: EXPECTED the parent's answer ACTUAL %+v", w.msg)
	}
}
