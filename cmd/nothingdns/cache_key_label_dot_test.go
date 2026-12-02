package main

import (
	"encoding/binary"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/nothingdns/nothingdns/internal/config"
	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/upstream"
	"github.com/nothingdns/nothingdns/internal/util"
)

// F913: a label may hold any octet, '.' included (RFC 2181 §11), so the
// 2-label name {"www.example","com"} is not www.example.com. Both render as
// "www.example.com." through Name.String(); the shared caches must still keep
// them apart, or one client's query plants an answer for the other name.

// labelDotUpstream answers by the wire QNAME: the 3-label www.example.com
// gets A 192.0.2.1, the 2-label {"www.example","com"} gets NXDOMAIN (with the
// com. SOA, so it is negatively cacheable) or SERVFAIL when fail is set.
func labelDotUpstream(t *testing.T, fail bool) (string, func() []int) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	var mu sync.Mutex
	var seen []int
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 13 {
				continue
			}
			first := int(buf[12])
			mu.Lock()
			seen = append(seen, first)
			mu.Unlock()
			q, err := protocol.UnpackMessage(append([]byte(nil), buf[:n]...))
			if err != nil || len(q.Questions) != 1 {
				continue
			}
			resp := &protocol.Message{Header: protocol.Header{ID: q.Header.ID, Flags: protocol.NewResponseFlags(protocol.RcodeSuccess)}, Questions: q.Questions}
			resp.Header.Flags.RD, resp.Header.Flags.RA = true, true
			switch {
			case first == 3:
				rr, _ := protocol.NewResourceRecord("www.example.com.", protocol.TypeA, protocol.ClassIN, 300, &protocol.RDataA{Address: [4]byte{192, 0, 2, 1}})
				rr.Name = q.Questions[0].Name
				resp.Answers = append(resp.Answers, rr)
			case fail:
				resp.Header.Flags.RCODE = protocol.RcodeServerFailure
			default:
				resp.Header.Flags.RCODE = protocol.RcodeNameError
				mn, _ := protocol.ParseName("a.gtld-servers.net.")
				rn, _ := protocol.ParseName("nstld.verisign-grs.com.")
				soa, _ := protocol.NewResourceRecord("com.", protocol.TypeSOA, protocol.ClassIN, 900,
					&protocol.RDataSOA{MName: mn, RName: rn, Serial: 1, Refresh: 1800, Retry: 900, Expire: 604800, Minimum: 900})
				resp.Authorities = append(resp.Authorities, soa)
			}
			out := make([]byte, 4096)
			if m, err := resp.Pack(out); err == nil {
				_, _ = pc.WriteTo(out[:m], addr)
			}
		}
	}()
	return pc.LocalAddr().String(), func() []int { mu.Lock(); defer mu.Unlock(); return append([]int(nil), seen...) }
}

// labelDotQuery is the wire query {"www.example","com"} A, through UnpackMessage
// as a client's packet would be.
func labelDotQuery(t *testing.T, do bool) *protocol.Message {
	t.Helper()
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b[0:], 0x4242)
	binary.BigEndian.PutUint16(b[2:], 0x0100) // RD
	binary.BigEndian.PutUint16(b[4:], 1)
	b = append(b, 11)
	b = append(b, "www.example"...)
	b = append(b, 3)
	b = append(b, "com"...)
	b = append(b, 0, 0, 1, 0, 1)
	m, err := protocol.UnpackMessage(b)
	if err != nil {
		t.Fatalf("unpack: %v", err)
	}
	if do {
		m.SetEDNS0(1232, true)
	}
	return m
}

func labelDotHandler(t *testing.T, addr string) *integratedHandler {
	t.Helper()
	cfg := config.DefaultConfig()
	mgr := NewCacheManager(cfg, util.NewLogger(util.ERROR, util.TextFormat, nil))
	t.Cleanup(mgr.Stop)
	h := newTestHandler()
	h.config = cfg
	h.cache = mgr.Cache
	uc, err := upstream.NewClient(upstream.Config{Servers: []string{addr}, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { uc.Close() })
	h.upstream = uc
	return h
}

func labelDotAsk(h *integratedHandler, q *protocol.Message) *protocol.Message {
	w := newCaptureWriter("10.0.0.2", "udp")
	h.ServeDNS(w, q)
	return w.msg
}

func TestCacheKeepsLabelDotNameApart(t *testing.T) {
	addr, seen := labelDotUpstream(t, false)
	h := labelDotHandler(t, addr)
	if r := labelDotAsk(h, labelDotQuery(t, false)); r == nil || r.Header.Flags.RCODE != protocol.RcodeNameError {
		t.Fatalf("odd name: %+v", r)
	}
	r := labelDotAsk(h, newTestQuery(t, "www.example.com.", protocol.TypeA))
	if r == nil || r.Header.Flags.RCODE != protocol.RcodeSuccess || len(r.Answers) != 1 {
		t.Fatalf("www.example.com. A after a query for {www.example}.com = %+v (upstream saw first labels %v); want the A record", r, seen())
	}
}

// TestFailureCacheKeepsSpaceLabelApart (F913): the failure-cache key must not
// trim or otherwise normalise the name — {" www","example","com"} (first
// label starts with a space octet) is not www.example.com, and its SERVFAIL
// must not be replayed for the real name.
func TestFailureCacheKeepsSpaceLabelApart(t *testing.T) {
	addr, seen := labelDotUpstream(t, true)
	h := labelDotHandler(t, addr)
	b := []byte{0x51, 0x51, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 4, ' ', 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	odd, err := protocol.UnpackMessage(b)
	if err != nil {
		t.Fatal(err)
	}
	labelDotAsk(h, odd)
	r := labelDotAsk(h, newTestQuery(t, "www.example.com.", protocol.TypeA))
	if r == nil || r.Header.Flags.RCODE != protocol.RcodeSuccess || len(r.Answers) != 1 {
		t.Fatalf("www.example.com. A after a SERVFAIL for {\" www\"}.example.com = %+v (upstream saw first labels %v); want the A record", r, seen())
	}
}
