package upstream

import (
	"fmt"
	"runtime/debug"
	"sync/atomic"
	"time"

	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/util"
)

// hedgeDelay is how long the selected server may take before another one is
// asked as well: 1 second with the default timeout of 5. The lower limit keeps
// a short timeout from sending every uncached query to two servers.
func hedgeDelay(timeout time.Duration) time.Duration {
	return max(timeout/5, 200*time.Millisecond)
}

// lateCount is the number of exchanges with a server that have been waiting
// for longer than hedgeDelay. While it is above zero, new queries go to
// another healthy server if there is one: each would otherwise hold a worker
// for hedgeDelay and an unfinished exchange until the timeout, and under load a
// single silent server stopped nearly all answers (F1027).
type lateCount struct{ n atomic.Int32 }

func (l *lateCount) isLate() bool { return l.n.Load() > 0 }

// watch counts an exchange that starts now once it is late. The returned
// function ends it.
func (l *lateCount) watch(delay time.Duration) (done func()) {
	timer := time.AfterFunc(delay, func() { l.n.Add(1) })
	return func() {
		if !timer.Stop() {
			l.n.Add(-1)
		}
	}
}

type queryResult struct {
	resp  *protocol.Message
	err   error
	asked bool
}

// usable reports whether the answer settles the query. Another RCODE, such as
// SERVFAIL, may be the trouble of that one server.
func (r queryResult) usable() bool {
	if r.err != nil || r.resp == nil {
		return false
	}
	rcode := r.resp.Header.Flags.RCODE
	return rcode == protocol.RcodeSuccess || rcode == protocol.RcodeNameError
}

// queryWithHedge asks first and, if that fails, failover. A server that drops
// packets fails only after two timeouts (UDP, then TCP), longer than clients
// wait, so once delay has passed failover is called while first goes on, and
// the first good answer wins (F1027).
//
// first is never cut short: a slow server's answer, or one that comes over TCP
// only, still counts, and a silent server still gets its strike. failover gets
// the error of first, nil while that is still running, and reports whether it
// asked a server; if it did not, it is called again once first has failed.
//
// Both get their own copy of msg, because the loser outlives this call.
func queryWithHedge(msg *protocol.Message, delay time.Duration,
	first func(*protocol.Message) (*protocol.Message, error),
	failover func(msg *protocol.Message, firstErr error) (resp *protocol.Message, err error, asked bool),
) (*protocol.Message, error) {
	run := func(done chan<- queryResult, ask func(*protocol.Message) queryResult) {
		query := msg.Copy()
		go func() {
			r := queryResult{asked: true, err: fmt.Errorf("upstream query panicked")}
			defer func() {
				// The caller's recover does not cover this goroutine.
				if p := recover(); p != nil {
					util.Errorf("upstream query panic: %v\n%s", p, debug.Stack())
				}
				done <- r
			}()
			r = ask(query)
		}()
	}
	release := func(done <-chan queryResult) {
		go drainQueryResult(done, func(r queryResult) *protocol.Message { return r.resp })
	}

	firstDone := make(chan queryResult, 1)
	run(firstDone, func(m *protocol.Message) queryResult {
		resp, err := first(m)
		return queryResult{resp: resp, err: err, asked: true}
	})
	timer := time.NewTimer(delay)
	defer timer.Stop()

	var otherDone chan queryResult // nil until failover runs beside first
	var other *queryResult         // its result, kept while first may do better
	for {
		select {
		case <-timer.C:
			otherDone = make(chan queryResult, 1)
			run(otherDone, func(m *protocol.Message) queryResult {
				resp, err, asked := failover(m, nil)
				return queryResult{resp: resp, err: err, asked: asked}
			})

		case r := <-otherDone:
			if r.usable() {
				release(firstDone)
				return r.resp, nil
			}
			otherDone, other = nil, &r

		case r := <-firstDone:
			if r.err == nil {
				if otherDone != nil {
					release(otherDone)
				} else if other != nil && other.resp != nil {
					other.resp.Release()
				}
				return r.resp, nil
			}
			if otherDone != nil {
				o := <-otherDone
				other = &o
			}
			if other != nil && other.asked {
				return other.resp, other.err
			}
			resp, err, asked := failover(msg, r.err)
			if !asked {
				return nil, r.err
			}
			return resp, err
		}
	}
}
