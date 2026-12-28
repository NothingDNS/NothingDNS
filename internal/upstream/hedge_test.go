package upstream

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nothingdns/nothingdns/internal/protocol"
)

func hedgeReply(rcode uint8) *protocol.Message {
	m := newTestQuery2(1)
	m.Header.Flags.RCODE = rcode
	return m
}

// The order in which the two servers finish is forced with channels.
func TestQueryWithHedge(t *testing.T) {
	errFirst, errOther := errors.New("first"), errors.New("other")
	ok, nx, servfail := hedgeReply(protocol.RcodeSuccess), hedgeReply(protocol.RcodeNameError), hedgeReply(protocol.RcodeServerFailure)
	for _, tt := range []struct {
		name       string
		otherFirst bool // failover finishes before first does
		first      *protocol.Message
		other      *protocol.Message
		want       *protocol.Message
		wantErr    error
	}{
		{"both good, failover sooner", true, ok, nx, nx, nil},
		{"both good, first sooner", false, ok, nx, ok, nil},
		{"SERVFAIL waits for first", true, ok, servfail, ok, nil},
		{"SERVFAIL is better than nothing", true, nil, servfail, servfail, nil},
		{"failover fails, first answers", true, ok, nil, ok, nil},
		{"first fails, failover answers later", false, nil, ok, ok, nil},
		{"both fail", true, nil, nil, nil, errOther},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// The server that must lose answers only when the query is over.
			started, otherDone, firstDone, over := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
			defer close(over)
			var calls atomic.Int32
			resp, err := queryWithHedge(newTestQuery2(1), time.Millisecond,
				func(*protocol.Message) (*protocol.Message, error) {
					defer close(firstDone)
					<-started
					if tt.otherFirst {
						<-otherDone
						if tt.want == tt.other && tt.first != nil {
							<-over
						}
					}
					if tt.first == nil {
						return nil, errFirst
					}
					return tt.first, nil
				},
				func(_ *protocol.Message, firstErr error) (*protocol.Message, error, bool) {
					calls.Add(1)
					if firstErr != nil {
						t.Error("asked again after it had already asked a server")
					}
					close(started)
					defer close(otherDone)
					if !tt.otherFirst {
						<-firstDone
						if tt.want == tt.first {
							<-over
						}
					}
					if tt.other == nil {
						return nil, errOther, true
					}
					return tt.other, nil, true
				})
			if resp != tt.want || !errors.Is(err, tt.wantErr) {
				t.Fatalf("got %p, %v; want %p, %v", resp, err, tt.want, tt.wantErr)
			}
			if n := calls.Load(); n != 1 {
				t.Fatalf("failover called %d times, want 1", n)
			}
		})
	}
}

// With no equal to ask while first is late, failover gets a second chance
// once first has failed.
func TestQueryWithHedgeAsksAgainAfterFailure(t *testing.T) {
	release := make(chan struct{})
	want := hedgeReply(protocol.RcodeSuccess)
	resp, err := queryWithHedge(newTestQuery2(1), time.Millisecond,
		func(*protocol.Message) (*protocol.Message, error) { <-release; return nil, errors.New("silent") },
		func(_ *protocol.Message, firstErr error) (*protocol.Message, error, bool) {
			if firstErr == nil {
				close(release)
				return nil, nil, false
			}
			return want, nil, true
		})
	if err != nil || resp != want {
		t.Fatalf("got %p, %v; want %p", resp, err, want)
	}
}

// A panic while asking a server used to be recovered by the DNS handler. In
// its own goroutine it would end the process.
func TestQueryWithHedgeSurvivesPanic(t *testing.T) {
	want := hedgeReply(protocol.RcodeSuccess)
	resp, err := queryWithHedge(newTestQuery2(1), time.Hour,
		func(*protocol.Message) (*protocol.Message, error) { panic("boom") },
		func(*protocol.Message, error) (*protocol.Message, error, bool) { return want, nil, true })
	if err != nil || resp != want {
		t.Fatalf("got %p, %v; want %p", resp, err, want)
	}
}
