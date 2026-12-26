package transfer

import (
	"bytes"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/util"
)

// queryMaster counts the question types it is asked. ixfr false: it answers
// IXFR with NOTIMP, as a server without RFC 1995 support does; soa false: it
// refuses SOA queries, as a server that only allows transfers might.
type queryMaster struct {
	*serialMaster
	asked map[uint16]*atomic.Int32
}

func newQueryMaster(t *testing.T, serial uint32, ixfr, soa bool) *queryMaster {
	t.Helper()
	r := newR31Master(t)
	m := &queryMaster{
		serialMaster: &serialMaster{addr: r.ln.Addr().String(), hungUp: make(chan struct{}, 64)},
		asked:        map[uint16]*atomic.Int32{protocol.TypeSOA: {}, protocol.TypeAXFR: {}, protocol.TypeIXFR: {}},
	}
	m.serial.Store(serial)
	stop := r.serve(func(c net.Conn) {
		go m.answerWith(c, func(req *protocol.Message) uint8 {
			q := req.Questions[0].QType
			m.asked[q].Add(1)
			switch {
			case q == protocol.TypeIXFR && !ixfr:
				return protocol.RcodeNotImplemented
			case q == protocol.TypeSOA && !soa:
				return protocol.RcodeRefused
			}
			return protocol.RcodeSuccess
		})
	})
	t.Cleanup(func() { stop() })
	return m
}

// F952: RFC 1034 §4.3.5 checks for changes with "a simple query to the primary
// for the SOA RR" and transfers the zone only when the serial changed. With
// transfer_type axfr, or a master without IXFR, every REFRESH transferred the
// full zone, since F949 from every master.
func TestSlaveRefreshTransfersOnlyChangedZone(t *testing.T) {
	for _, tc := range []struct {
		name, typ string
		ixfr, soa bool
		serial    uint32 // at the refresh; 7 is held
		axfr      int32  // full transfers at the refresh
		want      uint32
	}{
		{"axfr unchanged", "axfr", true, true, 7, 0, 7},
		{"ixfr unsupported, unchanged", "ixfr", false, true, 7, 0, 7},
		{"control: axfr changed", "axfr", true, true, 8, 1, 8},
		{"control: ixfr unsupported, changed", "ixfr", false, true, 8, 1, 8},
		{"control: SOA refused", "axfr", true, false, 8, 1, 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newQueryMaster(t, 7, tc.ixfr, tc.soa)
			clk := newP2Clock()
			_, sz := newMastersSlave(t, clk, tc.typ, 2*time.Second, m.serialMaster)
			refresh := clk.next(t)
			zone, before := sz.GetZone(), m.asked[protocol.TypeAXFR].Load()
			m.serial.Store(tc.serial)
			refresh.f()
			if next := clk.next(t); next.d != time.Hour {
				t.Fatalf("next timer %v, want the SOA REFRESH 1h", next.d)
			}
			if got := m.asked[protocol.TypeAXFR].Load() - before; got != tc.axfr {
				t.Errorf("%d full transfers, want %d", got, tc.axfr)
			}
			if got := sz.GetLastSerial(); got != tc.want {
				t.Errorf("serial %d, want %d", got, tc.want)
			}
			if same := sz.GetZone() == zone; same != (tc.serial == 7) {
				t.Errorf("zone object kept = %v", same)
			}
		})
	}
}

// querySOA takes only an authoritative answer for the zone, signed when a key
// is in use: a forged or cached "unchanged" would hold back an update.
func TestQuerySOARejectsUnusableAnswers(t *testing.T) {
	key := &TSIGKey{Name: "k.", Algorithm: HmacSHA256, Secret: []byte("0123456789abcdef0123456789abcdef")}
	other := &TSIGKey{Name: "k.", Algorithm: HmacSHA256, Secret: []byte("ffffffffffffffffffffffffffffffff")}
	for _, tc := range []struct {
		name         string
		client, sign *TSIGKey
		change       func(*protocol.Message)
		ok           bool
	}{
		{"plain", nil, nil, nil, true},
		{"signed", key, key, nil, true},
		{"unsigned with key", key, nil, nil, false},
		{"wrong secret", key, other, nil, false},
		{"not authoritative", nil, nil, func(m *protocol.Message) { m.Header.Flags.AA = false }, false},
		{"no answer", nil, nil, func(m *protocol.Message) { m.Answers = nil }, false},
		{"other owner", nil, nil, func(m *protocol.Message) { m.Answers[0].Name, _ = protocol.ParseName("other.com.") }, false},
		{"other ID", nil, nil, func(m *protocol.Message) { m.Header.ID++ }, false},
		{"refused", nil, nil, func(m *protocol.Message) { m.Header.Flags.RCODE = protocol.RcodeRefused }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newR31Master(t)
			stop := r.serve(func(c net.Conn) {
				defer c.Close()
				req := r31ReadRequest(c)
				resp := &protocol.Message{
					Header:    protocol.Header{ID: req.Header.ID, Flags: protocol.NewResponseFlags(protocol.RcodeSuccess)},
					Questions: req.Questions,
					Answers:   []*protocol.ResourceRecord{mkSOARR(t, 7)},
				}
				resp.Header.Flags.AA = true
				if tc.change != nil {
					tc.change(resp)
				}
				if tc.sign != nil {
					mac, err := TSIGRequestMAC(req)
					if err != nil {
						t.Error(err)
						return
					}
					rr, err := NewTSIGStreamSigner(tc.sign, mac, 300).Sign(resp)
					if err != nil {
						t.Error(err)
						return
					}
					resp.Additionals = append(resp.Additionals, rr)
				}
				_, _ = c.Write(frameMessage(t, resp))
			})
			defer stop()
			rr, err := NewAXFRClient(r.ln.Addr().String(), WithAXFRTimeout(2*time.Second)).querySOA("example.com.", tc.client)
			if (err == nil) != tc.ok {
				t.Fatalf("rr=%v err=%v, want ok=%v", rr, err, tc.ok)
			}
			if tc.ok && rr.Data.(*protocol.RDataSOA).Serial != 7 {
				t.Fatalf("SOA %v, want serial 7", rr)
			}
		})
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (l lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// F953: a master that failed was not reported when another one answered, so a
// redundant master could be down unnoticed.
func TestSlaveLogsFailedMasterWhenAnotherAnswers(t *testing.T) {
	up := newSerialMaster(t, 1)
	down := newSerialMaster(t, 0) // hangs up without an answer
	var mu sync.Mutex
	var buf bytes.Buffer
	prev := util.GetDefaultLogger()
	util.SetDefaultLogger(util.NewLogger(util.DEBUG, util.TextFormat, lockedWriter{&mu, &buf}))
	t.Cleanup(func() { util.SetDefaultLogger(prev) })
	clk := newP2Clock()
	newMastersSlave(t, clk, "axfr", 2*time.Second, down, up)
	clk.next(t)
	mu.Lock()
	defer mu.Unlock()
	if out := buf.String(); !strings.Contains(out, down.addr) {
		t.Errorf("log does not name the failed master %s:\n%s", down.addr, out)
	} else if strings.Contains(out, up.addr) {
		t.Errorf("log names the working master %s:\n%s", up.addr, out)
	}
}

// The SOA check must not add a wait of its own: a master that cannot be
// reached or stays silent costs no more timeouts than before F952. One that
// hangs up costs no wait and may still transfer.
func TestSlaveSOACheckAddsNoTimeout(t *testing.T) {
	const timeout = 300 * time.Millisecond
	for _, tc := range []struct {
		typ, master string
		asked       int // connections in the failed refresh
	}{
		{"axfr", "silent", 1},
		{"ixfr", "silent", 2},
		{"axfr", "hangs up", 2},
		{"ixfr", "hangs up", 3},
		{"axfr", "closed port", 0},
		{"ixfr", "closed port", 0},
	} {
		t.Run(tc.typ+"/"+tc.master, func(t *testing.T) {
			r := newR31Master(t)
			var asked atomic.Int32
			var failing atomic.Bool
			stop := r.serve(func(c net.Conn) {
				if !failing.Load() {
					r31ServeAXFR(7)(c)
					return
				}
				asked.Add(1)
				if tc.master == "silent" {
					_, _ = io.Copy(io.Discard, c) // until the client gives up
				}
				c.Close()
			})
			stopped := false
			t.Cleanup(func() {
				if !stopped {
					stop()
				}
			})
			clk := newP2Clock()
			_, sz := newMastersSlave(t, clk, tc.typ, timeout, &serialMaster{addr: r.ln.Addr().String()})
			refresh := clk.next(t)
			failing.Store(true)
			if tc.master == "closed port" {
				stop()
				stopped = true
			}
			refresh.f()
			if next := clk.next(t); next.d != 10*time.Minute {
				t.Fatalf("next timer %v, want the SOA RETRY 10m", next.d)
			}
			if got := int(asked.Load()); got != tc.asked || sz.GetLastSerial() != 7 {
				t.Fatalf("%d connections, serial %d; want %d and 7", got, sz.GetLastSerial(), tc.asked)
			}
		})
	}
}

func TestIsDialError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	_, err = NewAXFRClient(addr, WithAXFRTimeout(time.Second)).querySOA("example.com.", nil)
	if !isDialError(err) {
		t.Errorf("AXFR client, closed port: %v is not a dial error", err)
	}
	_, err = NewIXFRClient(addr, WithIXFRTimeout(time.Second)).Transfer("example.com.", 1, nil)
	if !isDialError(err) {
		t.Errorf("IXFR client, closed port: %v is not a dial error", err)
	}
	if isDialError(&net.OpError{Op: "read", Err: io.EOF}) || isDialError(nil) {
		t.Error("a read error or nil counted as a dial error")
	}
}
