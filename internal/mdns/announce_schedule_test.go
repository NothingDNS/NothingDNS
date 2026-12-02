package mdns

import (
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nothingdns/nothingdns/internal/protocol"
)

// F911: RFC 6762 §8.3 — a responder announces a new record at least twice,
// one second apart, and MUST NOT send regular periodic announcements. Time
// runs on the synctest fake clock; packets reach a loopback sink and are read
// after the bubble ends.

type announced struct {
	typ uint16
	ttl uint32
}

func announceDrain(sink *net.UDPConn) []announced {
	var out []announced
	buf := make([]byte, 9000)
	for {
		_ = sink.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		n, _, err := sink.ReadFromUDP(buf)
		if err != nil {
			return out
		}
		m, err := protocol.UnpackMessage(append([]byte(nil), buf[:n]...))
		if err != nil || !m.Header.Flags.QR {
			continue
		}
		for _, rr := range m.Answers {
			out = append(out, announced{rr.Type, rr.TTL})
		}
	}
}

// announceBubble runs fn against a started responder (real loopback socket,
// fake clock) and returns what reached the group sink. fn gets the responder
// and a stop function that behaves like Stop.
func announceBubble(t *testing.T, fn func(r *Responder, stop func())) []announced {
	t.Helper()
	sink := rfcListen(t, "127.0.0.1")
	defer sink.Close()
	conn := rfcListen(t, "127.0.0.1")
	defer conn.Close()
	synctest.Test(t, func(t *testing.T) {
		r := NewResponder(Config{Enabled: true, MulticastIP: "127.0.0.1", Port: sink.LocalAddr().(*net.UDPAddr).Port}, nil)
		stopCh := make(chan struct{})
		r.conn, r.stopCh, r.running = conn, stopCh, true
		r.wg.Add(1)
		go r.maintenanceLoop(stopCh)
		stopped := false
		stop := func() {
			if stopped {
				return
			}
			stopped = true
			r.lifecycleMu.Lock()
			r.running = false
			close(stopCh)
			r.lifecycleMu.Unlock()
			r.wg.Wait()
		}
		fn(r, stop)
		stop()
	})
	return announceDrain(sink)
}

func countType(got []announced, typ uint16, live bool) int {
	n := 0
	for _, a := range got {
		if a.typ == typ && (a.ttl > 0) == live {
			n++
		}
	}
	return n
}

func TestHostnameAnnouncedTwiceThenQuiet(t *testing.T) {
	got := announceBubble(t, func(r *Responder, _ func()) {
		if err := r.RegisterHostname("nothingdns.local.", net.IPv4(192, 0, 2, 7)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Minute)
		synctest.Wait()
	})
	if n := countType(got, protocol.TypeA, true); n != 2 {
		t.Fatalf("A announcements over 10 min = %d, want exactly 2 (no periodic re-announcement): %v", n, got)
	}
}

func TestSecondAnnouncementSpacedOneSecond(t *testing.T) {
	got := announceBubble(t, func(r *Responder, stop func()) {
		if err := r.RegisterHostname("nothingdns.local.", net.IPv4(192, 0, 2, 7)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(AnnounceDelay - time.Millisecond)
		synctest.Wait()
		stop() // stopping before the second announcement cancels it
	})
	if n := countType(got, protocol.TypeA, true); n != 1 {
		t.Fatalf("A announcements before 1 s / after Stop = %d, want 1: %v", n, got)
	}
}

func TestSecondAnnouncementAtOneSecond(t *testing.T) {
	got := announceBubble(t, func(r *Responder, stop func()) {
		if err := r.RegisterHostname("nothingdns.local.", net.IPv4(192, 0, 2, 7)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(AnnounceDelay)
		synctest.Wait()
		stop()
	})
	if n := countType(got, protocol.TypeA, true); n != 2 {
		t.Fatalf("A announcements at exactly +1 s = %d, want 2: %v", n, got)
	}
}

func TestNoAnnouncementAfterUnregister(t *testing.T) {
	svc := &Service{InstanceName: "printer", ServiceType: "_ipp._tcp", HostName: "printer.local.", Port: 631}
	got := announceBubble(t, func(r *Responder, _ func()) {
		if err := r.RegisterService(svc); err != nil {
			t.Fatal(err)
		}
		r.UnregisterService(svc.FullServiceName())
		time.Sleep(time.Minute)
		synctest.Wait()
	})
	// One live PTR (the first announcement), then the goodbye; the delayed
	// second announcement must not resurrect the withdrawn instance.
	if live, bye := countType(got, protocol.TypePTR, true), countType(got, protocol.TypePTR, false); live != 1 || bye != 1 {
		t.Fatalf("PTR live=%d goodbye=%d, want 1/1: %v", live, bye, got)
	}
	if got[len(got)-1].ttl != 0 {
		t.Fatalf("last record sent is not a goodbye: %v", got)
	}
}

// TestStopSendsGoodbyes (F912): RFC 6762 §10.1 — a clean shutdown withdraws
// the announced hostname with the same rdata and TTL 0.
func TestStopSendsGoodbyes(t *testing.T) {
	sink := rfcListen(t, "127.0.0.1")
	defer sink.Close()
	r := NewResponder(Config{Enabled: true, MulticastIP: "127.0.0.1", Port: sink.LocalAddr().(*net.UDPAddr).Port}, nil)
	r.conn = rfcListen(t, "127.0.0.1")
	r.stopCh, r.running = make(chan struct{}), true
	r.hostnames["nothingdns.local."] = net.IPv4(192, 0, 2, 7)
	r.Stop()
	got := announceDrain(sink)
	if len(got) != 1 || got[0] != (announced{protocol.TypeA, 0}) {
		t.Fatalf("records sent on Stop = %v, want one A with TTL 0", got)
	}
}
