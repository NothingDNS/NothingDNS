package upstream

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/nothingdns/nothingdns/internal/protocol"
)

// scriptedServer answers on one address over UDP and TCP with the given RCODE
// after delay; a negative delay means that it never answers, like a host whose
// packets are dropped: the TCP connection opens and stays silent.
func scriptedServer(t *testing.T, udp, tcp time.Duration, rcode uint8) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", l.Addr().String())
	if err != nil {
		l.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close(); pc.Close() })
	answer := func(q []byte) []byte {
		msg, err := protocol.UnpackMessage(q)
		if err != nil {
			return nil
		}
		msg.Header.Flags.QR = true
		msg.Header.Flags.RCODE = rcode
		buf := make([]byte, 512)
		n, err := msg.Pack(buf)
		if err != nil {
			return nil
		}
		return buf[:n]
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if udp >= 0 {
				reply := answer(buf[:n])
				time.AfterFunc(udp, func() { _, _ = pc.WriteTo(reply, from) })
			}
		}
	}()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { c.Close() })
			go func() {
				var size [2]byte
				for tcp >= 0 {
					if _, err := io.ReadFull(c, size[:]); err != nil {
						return
					}
					q := make([]byte, binary.BigEndian.Uint16(size[:]))
					if _, err := io.ReadFull(c, q); err != nil {
						return
					}
					time.Sleep(tcp)
					reply := answer(q)
					_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(reply))), reply...))
				}
			}()
		}
	}()
	return l.Addr().String()
}

const silent = -1

// silentPair returns a client and a load balancer that both ask first before
// second, and a function that tells how often first has failed so far.
func silentPair(t *testing.T, timeout time.Duration, first, second string) map[string]struct {
	query    func(*protocol.Message) (*protocol.Message, error)
	failures func() int
} {
	t.Helper()
	c, err := NewClient(Config{Servers: []string{first, second}, Strategy: "fastest", Timeout: timeout, HealthCheck: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	c.servers[0].latency, c.servers[1].latency = time.Microsecond, time.Hour
	lb := newFailoverTestLB([]*Server{
		{Address: first, healthy: true, latency: time.Microsecond},
		{Address: second, healthy: true, latency: time.Hour},
	}, Fastest)
	lb.timeout = timeout
	failures := func(s *Server) func() int {
		return func() int { s.mu.RLock(); defer s.mu.RUnlock(); return s.failCount }
	}
	return map[string]struct {
		query    func(*protocol.Message) (*protocol.Message, error)
		failures func() int
	}{
		"client":        {c.Query, failures(c.servers[0])},
		"load balancer": {lb.Query, failures(lb.servers[0])},
	}
}

// F1027: a server that never answers kept the query for two timeouts (UDP,
// then TCP), 10 seconds by default, before a working server was asked.
func TestSilentServerDoesNotHoldTheQuery(t *testing.T) {
	good := scriptedServer(t, 0, 0, protocol.RcodeSuccess)
	for name, u := range silentPair(t, time.Second, scriptedServer(t, silent, silent, 0), good) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			resp, err := u.query(newTestQuery2(1))
			if err != nil {
				t.Fatal(err)
			}
			resp.Release()
			if n := u.failures(); n != 0 {
				t.Fatal("answered only after the silent server had failed")
			}
			// It still gets its strike, or it would stay in use for ever.
			for deadline := time.Now().Add(10 * time.Second); u.failures() != 1; time.Sleep(10 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatalf("the silent server has %d failures, want 1", u.failures())
				}
			}
		})
	}
}

// While a query waits for a silent server, others must not join it: they would
// use up the workers, and the server would answer nobody.
func TestLateServerIsPassedOver(t *testing.T) {
	bad, good := scriptedServer(t, silent, silent, 0), scriptedServer(t, 0, 0, protocol.RcodeSuccess)
	c := newFailoverTestClient(t, "fastest", bad, good)
	c.servers[0].latency, c.servers[1].latency = time.Microsecond, time.Hour
	lb := newFailoverTestLB([]*Server{{Address: bad, healthy: true, latency: time.Microsecond}, {Address: good, healthy: true, latency: time.Hour}}, Fastest)
	lb.timeout = c.timeout
	group := NewAnycastGroup("10.0.0.1", time.Minute, time.Second)
	silentBackend, backend := anycastBackendAt(t, bad), anycastBackendAt(t, good)
	for _, b := range []*AnycastBackend{silentBackend, backend} {
		if err := group.AddBackend(b); err != nil {
			t.Fatal(err)
		}
	}
	silentBackend.latency, backend.latency = time.Microsecond, time.Hour
	anycast := newFailoverTestLB(nil, Fastest)
	anycast.timeout = c.timeout
	anycast.anycastGroups[group.AnycastIP] = group

	for name, u := range map[string]struct {
		observe func(func(string))
		query   func(*protocol.Message) (*protocol.Message, error)
		late    *lateCount
	}{
		"client":        {c.ObserveQueries, c.Query, &c.servers[0].late},
		"load balancer": {lb.ObserveQueries, lb.Query, &lb.servers[0].late},
		"anycast":       {anycast.ObserveQueries, anycast.Query, &silentBackend.late},
	} {
		t.Run(name, func(t *testing.T) {
			var asked queryCounts
			u.observe(asked.add)
			for i := range 20 {
				resp, err := u.query(newTestQuery2(uint16(i)))
				if err != nil {
					t.Fatal(err)
				}
				resp.Release()
			}
			asked.mu.Lock()
			n := asked.n[bad]
			asked.mu.Unlock()
			// The second query may start just before the server is marked late:
			// the mark and the answer to the first come from separate timers.
			if n < 1 || n > 2 {
				t.Errorf("20 queries asked the silent server %d times, want 1 or 2", n)
			}
			for deadline := time.Now().Add(20 * time.Second); u.late.isLate(); time.Sleep(10 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("the server is late for ever")
				}
			}
		})
	}
}

// Choosing the other server advanced the rotation too, so that with two servers
// every query met the bad one instead of every second.
func TestFailoverDoesNotSkewTheRotation(t *testing.T) {
	good, stop := failoverMockServer(t)
	defer stop()
	bad := deadUpstreamAddr(t)
	for _, strategy := range []string{"random", "round_robin"} {
		c := newFailoverTestClient(t, strategy, bad, good)
		lb := newFailoverTestLB([]*Server{{Address: bad, healthy: true}, {Address: good, healthy: true}}, StrategyFromString(strategy))
		for name, u := range map[string]struct {
			observe func(func(string))
			query   func(*protocol.Message) (*protocol.Message, error)
		}{"client": {c.ObserveQueries, c.Query}, "load balancer": {lb.ObserveQueries, lb.Query}} {
			var asked queryCounts
			u.observe(asked.add)
			for i := range 4 {
				resp, err := u.query(newTestQuery2(uint16(i)))
				if err != nil {
					t.Fatal(err)
				}
				resp.Release()
			}
			if asked.n[bad] != 2 {
				t.Errorf("%s, %s: 4 queries asked the bad server %d times, want 2", name, strategy, asked.n[bad])
			}
		}
	}
}

// Answers that arrived before the second server was asked in parallel must
// still arrive.
func TestSlowServerStillAnswers(t *testing.T) {
	for _, tt := range []struct {
		name          string
		first, second string
	}{
		{"second server refuses", scriptedServer(t, 800*time.Millisecond, silent, protocol.RcodeSuccess), scriptedServer(t, 0, 0, protocol.RcodeServerFailure)},
		{"second server is silent", scriptedServer(t, 800*time.Millisecond, silent, protocol.RcodeSuccess), scriptedServer(t, silent, silent, 0)},
		{"UDP is filtered", scriptedServer(t, silent, 0, protocol.RcodeSuccess), scriptedServer(t, silent, silent, 0)},
	} {
		for name, u := range silentPair(t, 3*time.Second, tt.first, tt.second) {
			t.Run(tt.name+"/"+name, func(t *testing.T) {
				t.Parallel()
				resp, err := u.query(newTestQuery2(1))
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Release()
				if resp.Header.Flags.RCODE != protocol.RcodeSuccess {
					t.Fatalf("rcode = %d, want the slow server's answer", resp.Header.Flags.RCODE)
				}
			})
		}
	}
}

// Standalone servers are the fallback of the anycast groups, not their equals:
// they may be public servers behind internal ones. A slow backend must not
// send them its queries.
func TestSlowAnycastBackendDoesNotReachTheFallback(t *testing.T) {
	group := NewAnycastGroup("10.0.0.1", time.Minute, time.Second)
	if err := group.AddBackend(anycastBackendAt(t, scriptedServer(t, 800*time.Millisecond, silent, protocol.RcodeSuccess))); err != nil {
		t.Fatal(err)
	}
	public := scriptedServer(t, 0, 0, protocol.RcodeNameError)
	lb := newFailoverTestLB([]*Server{{Address: public, healthy: true}}, Fastest)
	lb.timeout = 3 * time.Second
	lb.anycastGroups[group.AnycastIP] = group
	var asked queryCounts
	lb.ObserveQueries(asked.add)
	resp, err := lb.Query(newTestQuery2(1))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Release()
	asked.mu.Lock()
	defer asked.mu.Unlock()
	if resp.Header.Flags.RCODE != protocol.RcodeSuccess || asked.n[public] != 0 {
		t.Fatalf("rcode = %d, fallback asked %d times", resp.Header.Flags.RCODE, asked.n[public])
	}
}
