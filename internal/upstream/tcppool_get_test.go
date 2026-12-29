package upstream

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/nothingdns/nothingdns/internal/protocol"
)

// ============================================================================
// tcpConnPool.get — branch coverage
//
// get() is the upstream hot path for TCP reuse. Branches: closed pool,
// idle reuse (valid, idle-timeout evict, deadline-probe errors on both
// the probe and the reset), overflow direct dial when maxTotal is
// reached, fresh dial, and dial failure decrementing active. Complements
// the existing put/closeAll tests in coverage_test.go.
// ============================================================================

// deadlineErrConn makes SetReadDeadline fail by deadline VALUE rather than
// call order: the platform probes differ in whether they arm deadlines
// themselves (unix: never; Windows: once per probe), so a call-index pin
// would couple the tests to one platform's probe. Passing calls are
// forwarded so a probe's own deadline stays enforced.
//   - failAll     → every SetReadDeadline fails (the set branch)
//   - failOnReset → only the zero-time reset fails (the reset branch)
type deadlineErrConn struct {
	net.Conn
	calls       int
	failAll     bool
	failOnReset bool
	failWith    error
	gotDeadline []time.Time
}

func (c *deadlineErrConn) SetReadDeadline(t time.Time) error {
	c.calls++
	c.gotDeadline = append(c.gotDeadline, t)
	if c.failAll || (c.failOnReset && t.IsZero()) {
		return c.failWith
	}
	return c.Conn.SetReadDeadline(t)
}

func TestTCPPoolGet_ClosedPool(t *testing.T) {
	pool := &tcpConnPool{closed: true}
	if _, err := pool.get(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("get() on closed pool = %v, want net.ErrClosed", err)
	}
}

func TestTCPPoolGet_IdleReuseValid(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()

	pool := &tcpConnPool{maxIdle: 2, maxTotal: 4, idleTimeout: time.Minute}
	idle := &tcpConn{pool: pool, conn: clientConn, lastUsedAt: time.Now()}
	pool.idle = append(pool.idle, idle)

	got, err := pool.get()
	if err != nil {
		t.Fatalf("get(): %v", err)
	}
	if got != idle {
		t.Fatalf("get() returned a different conn than the idle one")
	}
	if !got.inUse.Load() {
		t.Error("reused conn not marked inUse")
	}
	if len(pool.idle) != 0 {
		t.Errorf("idle list = %d, want 0", len(pool.idle))
	}
}

func TestTCPPoolGet_IdleTimeoutEvicted(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	clientConn, serverConn := net.Pipe()
	defer serverConn.Close()

	pool := newTCPConnPool(ln.Addr().String(), 2, 4, time.Millisecond, 2*time.Second)
	// lastUsedAt far in the past: the idle conn must be evicted (not
	// reused), and get() falls through to a fresh dial to the listener.
	stale := &tcpConn{pool: pool, conn: clientConn, lastUsedAt: time.Now().Add(-time.Hour)}
	pool.idle = append(pool.idle, stale)
	pool.active = 1

	got, err := pool.get()
	if err != nil {
		t.Fatalf("get(): %v", err)
	}
	defer got.close()
	if got == stale {
		t.Fatal("stale idle conn was reused instead of evicted")
	}
	if len(pool.idle) != 0 {
		t.Errorf("idle list = %d after eviction, want 0", len(pool.idle))
	}
}

func TestTCPPoolGet_IdleProbeDeadlineError(t *testing.T) {
	probeErr := errors.New("probe deadline failed")
	clientConn, serverConn := net.Pipe()
	defer serverConn.Close()

	pool := &tcpConnPool{maxIdle: 2, maxTotal: 4, idleTimeout: time.Minute}
	// failAll: the probe (Windows arms its own deadline) and the zero-read
	// check must both surface the error; get() reports whichever hits first.
	conn := &deadlineErrConn{Conn: clientConn, failAll: true, failWith: probeErr}
	pool.idle = append(pool.idle, &tcpConn{pool: pool, conn: conn, lastUsedAt: time.Now()})

	got, err := pool.get()
	if !errors.Is(err, probeErr) {
		t.Fatalf("get() = (%v, %v), want probe error", got, err)
	}
	if len(pool.idle) != 0 {
		t.Errorf("broken idle conn not removed: %d left", len(pool.idle))
	}
}

func TestTCPPoolGet_IdleResetDeadlineError(t *testing.T) {
	resetErr := errors.New("reset deadline failed")
	clientConn, serverConn := net.Pipe()
	defer serverConn.Close()

	pool := &tcpConnPool{maxIdle: 2, maxTotal: 4, idleTimeout: time.Minute}
	// The deadline-set (and the Windows probe's own arm) succeed; only the
	// zero-time reset fails.
	conn := &deadlineErrConn{Conn: clientConn, failOnReset: true, failWith: resetErr}
	pool.idle = append(pool.idle, &tcpConn{pool: pool, conn: conn, lastUsedAt: time.Now()})

	got, err := pool.get()
	if !errors.Is(err, resetErr) {
		t.Fatalf("get() = (%v, %v), want reset error", got, err)
	}
	if len(pool.idle) != 0 {
		t.Errorf("broken idle conn not removed: %d left", len(pool.idle))
	}
}

func TestTCPPoolGet_FreshDial(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	pool := newTCPConnPool(ln.Addr().String(), 2, 4, time.Minute, 2*time.Second)

	got, err := pool.get()
	if err != nil {
		t.Fatalf("get(): %v", err)
	}
	defer got.close()
	if got.pool != pool {
		t.Error("fresh conn not attached to pool")
	}
	if pool.active != 1 {
		t.Errorf("active = %d, want 1", pool.active)
	}
}

func TestTCPPoolGet_DialFailureRollsBackActive(t *testing.T) {
	// Port with nothing listening: dial fails fast with ECONNREFUSED.
	pool := newTCPConnPool("127.0.0.1:1", 2, 4, time.Minute, 2*time.Second)

	got, err := pool.get()
	if err == nil {
		got.close()
		t.Fatal("expected dial error to closed port")
	}
	if pool.active != 0 {
		t.Errorf("active = %d after dial failure, want 0", pool.active)
	}
}

func TestTCPPoolGet_OverflowDirectDial(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	// Pool at capacity: get() must still succeed via an unpooled direct
	// connection (pool field nil) rather than blocking or failing.
	pool := newTCPConnPool(ln.Addr().String(), 2, 1, time.Minute, 2*time.Second)
	pool.active = 1 // at maxTotal

	got, err := pool.get()
	if err != nil {
		t.Fatalf("get(): %v", err)
	}
	defer got.close()
	if got.pool != nil {
		t.Error("overflow conn must not reference the pool")
	}
	if pool.active != 1 {
		t.Errorf("active = %d, overflow must not change it", pool.active)
	}
}

func TestNewTCPConnPoolDefaults(t *testing.T) {
	// Zero/negative inputs fall back to documented defaults.
	pool := newTCPConnPool("127.0.0.1:53", 0, -1, 0, 0)
	if pool.maxIdle != 4 {
		t.Errorf("maxIdle = %d, want default 4", pool.maxIdle)
	}
	if pool.maxTotal != 64 {
		t.Errorf("maxTotal = %d, want default 64", pool.maxTotal)
	}
	if pool.idleTimeout != 30*time.Second {
		t.Errorf("idleTimeout = %v, want default 30s", pool.idleTimeout)
	}
	if pool.dialTimeout != 0 {
		t.Errorf("dialTimeout = %v, want preserved 0", pool.dialTimeout)
	}

	// Positive inputs pass through untouched.
	pool2 := newTCPConnPool("127.0.0.1:53", 3, 9, 5*time.Second, time.Second)
	if pool2.maxIdle != 3 || pool2.maxTotal != 9 || pool2.idleTimeout != 5*time.Second || pool2.dialTimeout != time.Second {
		t.Errorf("explicit values not preserved: %+v", pool2)
	}
}

// F1031: a query in progress when a reload closes the client can still repeat
// over TCP; it opens a connection of its own.
func TestQueryTCPAfterClose(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			var head [2]byte
			if _, err := io.ReadFull(conn, head[:]); err == nil {
				body := make([]byte, int(head[0])<<8|int(head[1]))
				if _, err := io.ReadFull(conn, body); err == nil {
					body[2] |= 0x80 // QR
					_, _ = conn.Write(append(head[:], body...))
				}
			}
			_, _ = io.Copy(io.Discard, conn) // until the client closes it
			conn.Close()
		}
	}()
	c, err := NewClient(Config{Servers: []string{ln.Addr().String()}, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	ask := func(when string) {
		t.Helper()
		q, err := protocol.NewQuery(7, "www.example.", protocol.TypeA)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.queryTCP(c.servers[0], q); err != nil {
			t.Fatalf("%s: %v", when, err)
		}
	}
	ask("before Close")
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	ask("after Close")
}
