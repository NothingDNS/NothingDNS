package mdns

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/nothingdns/nothingdns/internal/protocol"
)

// probeQuestions returns the lower-cased question names of the queries in msgs.
func probeQuestions(msgs []*protocol.Message) []string {
	var out []string
	for _, m := range msgs {
		if m.Header.Flags.QR {
			continue
		}
		for _, q := range m.Questions {
			out = append(out, strings.ToLower(q.Name.String()))
		}
	}
	return out
}

// TestServiceProbesInstanceName (F917): a service claims SRV/TXT at its
// instance name, so that is the name it probes (RFC 6762 §8.1). Its HostName
// is only the SRV target, owned by that host.
func TestServiceProbesInstanceName(t *testing.T) {
	r, sink := rgHarness(t, true)
	if err := r.RegisterService(testWebService()); err != nil {
		t.Fatal(err)
	}
	got := probeQuestions(rgDrain(t, sink))
	if len(got) != 3 {
		t.Fatalf("probe questions %v, want 3", got)
	}
	for _, n := range got {
		if n != "webserver._http._tcp.local." {
			t.Fatalf("probe question %q, want webserver._http._tcp.local.", n)
		}
	}
}

// probeReply packs a peer's mDNS response holding one A record for name.
func probeReply(t *testing.T, name string) []byte {
	t.Helper()
	msg := protocol.NewMessage(protocol.Header{Flags: protocol.NewResponseFlags(protocol.RcodeSuccess), ANCount: 1})
	msg.Header.Flags.AA = true
	rr, err := protocol.NewResourceRecord(name, protocol.TypeA, protocol.ClassIN|0x8000, 120, &protocol.RDataA{Address: [4]byte{192, 0, 2, 200}})
	if err != nil {
		t.Fatal(err)
	}
	msg.Answers = append(msg.Answers, rr)
	buf := make([]byte, msg.WireLength())
	n, err := msg.Pack(buf)
	if err != nil {
		t.Fatal(err)
	}
	return buf[:n]
}

// registerWithReply registers name and, once the first probe is on the wire,
// hands reply to the receive path as a peer's packet would arrive.
func registerWithReply(t *testing.T, r *Responder, sink *net.UDPConn, name string, reply []byte) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- r.RegisterHostname(name, net.IPv4(192, 0, 2, 7)) }()
	buf := make([]byte, 9000)
	if err := sink.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for {
		n, _, err := sink.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("no probe seen: %v", err)
		}
		if m, err := protocol.UnpackMessage(append([]byte(nil), buf[:n]...)); err == nil && !m.Header.Flags.QR {
			break
		}
	}
	r.handlePacket(reply, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 200), Port: DefaultPort})
	return <-done
}

// TestProbeConflictDefersToExistingHost (F918): a response naming the probed
// name, received during probing, is a conflict and the host MUST defer (RFC
// 6762 §8.1), with or without browsing enabled. A response for another name is
// not a conflict.
func TestProbeConflictDefersToExistingHost(t *testing.T) {
	for _, browser := range []bool{false, true} {
		r, sink := rgHarness(t, true)
		r.config.Browser = browser
		if err := registerWithReply(t, r, sink, "taken.local.", probeReply(t, "TAKEN.local.")); err == nil {
			t.Fatalf("browser=%v: registration succeeded against a defending host", browser)
		}
		r.hostnamesMu.RLock()
		stored := r.hostnames["taken.local."]
		r.hostnamesMu.RUnlock()
		if stored != nil {
			t.Fatalf("browser=%v: conflicting name stored", browser)
		}
		for _, m := range rgDrain(t, sink) {
			if m.Header.Flags.QR {
				t.Fatalf("browser=%v: announced a conflicting name", browser)
			}
		}
	}

	r, sink := rgHarness(t, true)
	if err := registerWithReply(t, r, sink, "free.local.", probeReply(t, "other.local.")); err != nil {
		t.Fatalf("reply for another name blocked registration: %v", err)
	}
}
