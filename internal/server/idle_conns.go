package server

import (
	"net"
	"sync"
	"time"

	"github.com/nothingdns/nothingdns/internal/protocol"
)

// idleConns knows which connections of a stream transport wait for another
// query. A client that reaches its connection limit gets the one that has been
// idle the longest closed instead of its new one refused (RFC 7766 §6.2.3):
// BIND keeps the connection of a zone transfer open for some seconds, so a
// secondary with many zones used up the limit with idle connections.
type idleConns struct {
	mu    sync.Mutex
	conns map[net.Conn]*connUse
}

type connUse struct {
	ip      string
	queries int       // being answered
	since   time.Time // when the last of them was answered
	dso     bool      // has a DSO session, which is meant to stay open
}

// begin notes that data, a query, arrived on conn.
func (t *idleConns) begin(conn net.Conn, data []byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	u := t.conns[conn]
	if u == nil {
		if t.conns == nil {
			t.conns = make(map[net.Conn]*connUse)
		}
		u = &connUse{ip: getIP(conn.RemoteAddr())}
		t.conns[conn] = u
	}
	u.queries++
	if len(data) > 2 && data[2]>>3&0x0F == protocol.OpcodeDSO {
		u.dso = true
	}
}

// end notes that a query on conn was dealt with.
func (t *idleConns) end(conn net.Conn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if u := t.conns[conn]; u != nil {
		u.queries--
		u.since = time.Now()
	}
}

func (t *idleConns) remove(conn net.Conn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.conns, conn)
}

// closeOldest closes the connection of ip that has been idle the longest. It
// returns false if there is none. A connection that has not had a query yet
// does not count as idle: its first one may be on the way.
func (t *idleConns) closeOldest(ip string) bool {
	t.mu.Lock()
	var oldest net.Conn
	var since time.Time
	for conn, u := range t.conns {
		if u.ip == ip && u.queries == 0 && !u.dso && (oldest == nil || u.since.Before(since)) {
			oldest, since = conn, u.since
		}
	}
	delete(t.conns, oldest)
	t.mu.Unlock()
	if oldest == nil {
		return false
	}
	// Its reader ends and gives the slot back. Not awaited: closing a TLS
	// connection can take seconds if the client does not read.
	go func() { _ = oldest.Close() }()
	return true
}
