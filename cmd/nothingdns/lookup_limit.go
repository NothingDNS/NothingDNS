package main

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/server"
)

// maxLookups is how many client queries may wait for other servers at the same
// time. It equals the number of workers a UDP socket can add to its own, so
// that waiting queries never hold all of them, and names from local zones and
// the cache are always answered (F1030).
const maxLookups = server.UDPMaxWaiting

// lookupLimit counts the client queries that wait for other servers. The zero
// value is ready to use.
type lookupLimit struct {
	running  atomic.Int32
	lastWarn atomic.Int64 // Unix seconds
}

// begin reports whether one more query may wait; if so, end must follow.
func (l *lookupLimit) begin() bool {
	if l.running.Add(1) <= maxLookups {
		return true
	}
	l.running.Add(-1)
	return false
}

func (l *lookupLimit) end() { l.running.Add(-1) }

// warnDue reports at most once a minute that the limit should be logged.
func (l *lookupLimit) warnDue() bool {
	now, last := time.Now().Unix(), l.lastWarn.Load()
	return now-last >= 60 && l.lastWarn.CompareAndSwap(last, now)
}

// limitLookups runs next, a stage that asks other servers, unless maxLookups
// queries are doing so already: then it answers at once, from the stale cache
// or with SERVFAIL.
func limitLookups(h *integratedHandler, next Stage) Stage {
	return func(ctx context.Context, q *query, w server.ResponseWriter) (bool, error) {
		live := h.live()
		if live.resolver == nil && live.upstream == nil && live.loadBalancer == nil {
			return next(ctx, q, w)
		}
		if h.lookups.begin() {
			defer h.lookups.end()
			return next(ctx, q, w)
		}
		if h.lookups.warnDue() {
			h.logger.Warnf("%d queries are waiting for other DNS servers; further ones for names that are not cached get SERVFAIL", maxLookups)
		}
		if h.serveStaleOnFailedRefresh(q, "too many lookups") {
			return true, nil
		}
		// Not a failure of this name: nothing is remembered (RFC 9520).
		sendErrorWithEDE(q.currentWriter, q.msg, protocol.RcodeServerFailure, protocol.EDENotReady, "too many queries are waiting for other servers")
		return true, nil
	}
}
