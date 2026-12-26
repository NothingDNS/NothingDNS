package transfer

import (
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nothingdns/nothingdns/internal/protocol"
)

// serialMaster answers as RFC 1995 §2 asks: an IXFR whose serial is the same
// or newer gets the master's SOA alone, everything else the full zone. Like
// this server's own TCP listener it leaves the connection open for further
// queries; hungUp counts the connections the client closed.
type serialMaster struct {
	addr   string
	serial atomic.Uint32
	conns  atomic.Int32
	hungUp chan struct{}
}

func newSerialMaster(t *testing.T, serial uint32) *serialMaster {
	t.Helper()
	r := newR31Master(t)
	m := &serialMaster{addr: r.ln.Addr().String(), hungUp: make(chan struct{}, 64)}
	m.serial.Store(serial)
	stop := r.serve(func(c net.Conn) { m.conns.Add(1); go m.answer(c) })
	t.Cleanup(func() { stop() })
	return m
}

func (m *serialMaster) answer(c net.Conn) {
	m.answerWith(c, func(*protocol.Message) uint8 { return protocol.RcodeSuccess })
}

// answerWith answers with the rcode the callback returns for the request; a
// response other than NOERROR has no records.
func (m *serialMaster) answerWith(c net.Conn, rcodeFor func(*protocol.Message) uint8) {
	defer c.Close()
	req := r31ReadRequest(c)
	if req == nil {
		return
	}
	serial := m.serial.Load()
	if serial == 0 {
		return
	}
	origin, _ := protocol.ParseName("example.com.")
	www, _ := protocol.ParseName("www.example.com.")
	soa := &protocol.ResourceRecord{Name: origin, Type: protocol.TypeSOA, Class: protocol.ClassIN, TTL: 300,
		Data: &protocol.RDataSOA{MName: origin, RName: origin, Serial: serial, Refresh: 3600, Retry: 600, Expire: 86400, Minimum: 60}}
	a := &protocol.ResourceRecord{Name: www, Type: protocol.TypeA, Class: protocol.ClassIN, TTL: 300,
		Data: &protocol.RDataA{Address: [4]byte{192, 0, 2, byte(serial)}}}
	answers := []*protocol.ResourceRecord{soa, a, soa}
	flags := protocol.NewResponseFlags(rcodeFor(req))
	flags.AA = true
	switch {
	case flags.RCODE != protocol.RcodeSuccess:
		answers = nil
	case req.Questions[0].QType == protocol.TypeSOA:
		answers = answers[:1]
	case req.Questions[0].QType == protocol.TypeIXFR:
		if held := req.Authorities[0].Data.(*protocol.RDataSOA).Serial; !serialIsNewer(serial, held) {
			answers = answers[:1]
		}
	}
	resp := &protocol.Message{
		Header:    protocol.Header{ID: req.Header.ID, Flags: flags, QDCount: 1},
		Questions: req.Questions,
		Answers:   answers,
	}
	buf := make([]byte, 2+65535)
	n, err := resp.Pack(buf[2:])
	if err != nil {
		return
	}
	buf[0], buf[1] = byte(n>>8), byte(n)
	_, _ = c.Write(buf[:2+n])
	_, _ = io.Copy(io.Discard, c)
	m.hungUp <- struct{}{}
}

func newMastersSlave(t *testing.T, clk *p2Clock, transferType string, timeout time.Duration, masters ...*serialMaster) (*SlaveManager, *SlaveZone) {
	t.Helper()
	sm := NewSlaveManager(nil)
	sm.SetClock(clk.Now, clk.AfterFunc)
	cfg := r31Config()
	cfg.TransferType, cfg.Timeout = transferType, timeout
	for _, m := range masters {
		cfg.Masters = append(cfg.Masters, m.addr)
	}
	if err := sm.AddSlaveZone(cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sm.Stop)
	return sm, sm.GetSlaveZone("example.com.")
}

// F948: RFC 1034 §4.3.5 has a secondary discard its copy once EXPIRE has
// passed, so the discarded copy's serial must not refuse what the master
// serves now. A master rebuilt with a lower serial kept the expired zone
// unserved until this server was restarted.
func TestSlaveExpiredZoneAcceptsLowerSerial(t *testing.T) {
	for _, typ := range []string{"axfr", "ixfr"} {
		for _, trigger := range []string{"retry", "notify"} {
			t.Run(typ+"/"+trigger, func(t *testing.T) {
				m := newSerialMaster(t, 100)
				clk := newP2Clock()
				sm, sz := newMastersSlave(t, clk, typ, 500*time.Millisecond, m)
				clk.next(t)
				loaded := clk.Now()

				// Control: before EXPIRE the lower serial is refused.
				m.serial.Store(5)
				sm.performZoneTransfer("example.com.")
				retry := clk.next(t)
				if sz.GetLastSerial() != 100 || !sz.IsServable() {
					t.Fatalf("control: serial=%d servable=%v, want 100/true", sz.GetLastSerial(), sz.IsServable())
				}

				clk.set(loaded.Add(86400 * time.Second))
				if sz.IsServable() {
					t.Fatal("control: zone still servable after EXPIRE")
				}
				if trigger == "retry" {
					retry.f()
				} else {
					sm.handleNotify(&NOTIFYRequest{ZoneName: "example.com.", Serial: 5})
				}
				select {
				case <-clk.armed:
				case <-time.After(3 * time.Second):
					t.Fatal("the NOTIFY started no transfer of the expired zone")
				}
				if sz.GetLastSerial() != 5 || !sz.IsServable() {
					t.Fatalf("serial=%d servable=%v, want 5/true", sz.GetLastSerial(), sz.IsServable())
				}
				// The master's data, not the discarded copy under a new serial.
				z := sz.GetZone()
				if www := z.Records["www.example.com."]; z.SOA.Serial != 5 || len(www) != 1 || www[0].RData != "192.0.2.5" {
					t.Fatalf("SOA serial %d, www %v; want 5 and 192.0.2.5", z.SOA.Serial, www)
				}
			})
		}
	}
}

// F949: a master that has nothing new ended the refresh, so a change known to
// another master waited until the first one caught up. RFC 1996 §3.11: a
// NOTIFY from one master may arrive before the others have updated, and on
// REFRESH "all known masters should be queried in turn".
func TestSlaveAsksOtherMastersWhenFirstLags(t *testing.T) {
	for _, tc := range []struct {
		name          string
		first, second uint32 // serials once 1 is loaded
		notify        bool
		want          uint32
	}{
		{"control: first master has it", 2, 2, true, 2},
		{"notify, first unchanged", 1, 2, true, 2},
		{"refresh, first unchanged", 1, 2, false, 2},
		{"notify, first only partly updated", 2, 3, true, 3},
		{"nothing new anywhere", 1, 1, false, 1},
		{"first unchanged, second down", 1, 0, false, 1},
		{"first down, second unchanged", 0, 1, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m1, m2 := newSerialMaster(t, 1), newSerialMaster(t, 1)
			clk := newP2Clock()
			sm, sz := newMastersSlave(t, clk, "ixfr", 500*time.Millisecond, m1, m2)
			refresh := clk.next(t)
			m1.serial.Store(tc.first) // 0: hangs up without an answer
			m2.serial.Store(tc.second)
			if tc.notify {
				sm.handleNotify(&NOTIFYRequest{ZoneName: "example.com.", Serial: tc.second})
			} else {
				refresh.f()
			}
			if next := clk.next(t); next.d != time.Hour {
				t.Fatalf("next timer %v, want the SOA REFRESH 1h", next.d)
			}
			if got := sz.GetLastSerial(); got != tc.want {
				t.Fatalf("serial=%d, want %d", got, tc.want)
			}
		})
	}

	// The state right after taking a change from the second master: the first
	// one is now behind this server, which is neither a failure nor a rollback.
	t.Run("first master behind this server", func(t *testing.T) {
		m1, m2 := newSerialMaster(t, 3), newSerialMaster(t, 3)
		clk := newP2Clock()
		_, sz := newMastersSlave(t, clk, "ixfr", 500*time.Millisecond, m1, m2)
		refresh := clk.next(t)
		m1.serial.Store(2)
		refresh.f()
		if next := clk.next(t); next.d != time.Hour || sz.GetLastSerial() != 3 {
			t.Fatalf("next timer %v serial=%d, want 1h/3", next.d, sz.GetLastSerial())
		}
	})
}

// An expired zone that got its data back must not then be rolled back by the
// next, older master asked in the same run.
func TestSlaveExpiredZoneNotRolledBackByLaggingMaster(t *testing.T) {
	m1, m2 := newSerialMaster(t, 5), newSerialMaster(t, 4)
	clk := newP2Clock()
	sm, sz := newMastersSlave(t, clk, "ixfr", 500*time.Millisecond, m1, m2)
	clk.next(t)
	clk.set(clk.Now().Add(86400 * time.Second))
	sm.handleNotify(&NOTIFYRequest{ZoneName: "example.com.", Serial: 6})
	clk.next(t)
	if m2.conns.Load() != 1 {
		t.Fatalf("second master asked %d times, want 1", m2.conns.Load())
	}
	if sz.GetLastSerial() != 5 || !sz.IsServable() {
		t.Fatalf("serial=%d servable=%v, want 5/true", sz.GetLastSerial(), sz.IsServable())
	}
}

// F950: the up-to-date answer is one SOA (RFC 1995 §2). The client went on
// reading until the transfer timeout when the master kept the connection
// open, holding back NOTIFYs and shutdown for that long.
func TestSlaveUpToDateAnswerEndsTransferAtOnce(t *testing.T) {
	m := newSerialMaster(t, 1)
	clk := newP2Clock()
	_, sz := newMastersSlave(t, clk, "ixfr", 20*time.Second, m)
	refresh := clk.next(t)
	<-m.hungUp // control: the full transfer ends at its closing SOA

	refresh.f()
	select {
	case <-m.hungUp:
	case <-time.After(5 * time.Second):
		t.Fatal("client still waiting 5s after the complete up-to-date answer (timeout 20s)")
	}
	clk.next(t)
	if sz.GetLastSerial() != 1 || !sz.IsServable() {
		t.Fatalf("serial=%d servable=%v, want 1/true", sz.GetLastSerial(), sz.IsServable())
	}
}

// Ending at a lone SOA applies to a message that holds nothing else: a full
// zone in one message is still read whole, and a signed answer must be signed.
func TestIXFRClientLoneSOAEnds(t *testing.T) {
	run := func(msgs []ixfrTestMsg, key *TSIGKey) (int, error) {
		client, server := net.Pipe()
		defer client.Close()
		frames := ixfrStreamFrames(t, 0x4242, msgs)
		go func() { // never closes: only the client can end the transfer
			for _, f := range frames {
				if _, err := server.Write(f); err != nil {
					return
				}
			}
		}()
		c := NewIXFRClient("unused:53", WithIXFRTimeout(2*time.Second), withIXFRLoneSOAEnds())
		recs, err := c.receiveIXFRResponse(client, 0x4242, key, 200)
		return len(recs), err
	}
	if n, err := run([]ixfrTestMsg{{answers: []*protocol.ResourceRecord{mkSOARR(t, 200)}}}, nil); n != 1 || err != nil {
		t.Errorf("lone SOA: %d records, err %v; want 1, nil", n, err)
	}
	full := []*protocol.ResourceRecord{mkSOARR(t, 100), mkARR(t, "www.example.com.", 192, 0, 2, 1), mkSOARR(t, 100)}
	if n, err := run([]ixfrTestMsg{{answers: full}}, nil); n != 3 || err != nil {
		t.Errorf("full zone in one message: %d records, err %v; want 3, nil", n, err)
	}
	key := &TSIGKey{Name: "k.", Algorithm: HmacSHA256, Secret: []byte("0123456789abcdef0123456789abcdef")}
	if _, err := run([]ixfrTestMsg{{answers: full[:1]}}, key); err == nil {
		t.Error("unsigned lone SOA accepted although a key is required")
	}
}
