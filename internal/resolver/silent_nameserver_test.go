package resolver

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nothingdns/nothingdns/internal/protocol"
)

// scriptedNS answers after the delay of the address, never if it is negative.
type scriptedNS struct {
	delays           map[string]time.Duration
	asked, cancelled atomic.Int32
}

func (s *scriptedNS) QueryContext(ctx context.Context, msg *protocol.Message, addr string) (*protocol.Message, error) {
	s.asked.Add(1)
	delay := s.delays[addr]
	if delay < 0 {
		delay = 24 * time.Hour
	}
	select {
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.Canceled) {
			s.cancelled.Add(1)
		}
		return nil, ctx.Err()
	case <-time.After(delay):
	}
	resp := msg.Copy()
	resp.Header.Flags.QR, resp.Header.Flags.AA = true, true
	name, _ := protocol.ParseName(msg.Questions[0].Name.String())
	resp.AddAnswer(&protocol.ResourceRecord{Name: name, Type: protocol.TypeA, Class: protocol.ClassIN, TTL: 60, Data: &protocol.RDataA{Address: [4]byte{198, 18, 0, 1}}})
	return resp, nil
}

// F1029: a nameserver that did not answer used up the time of the whole
// resolution, so the zone's working servers were never asked.
func TestSilentNameserverDoesNotEndTheResolution(t *testing.T) {
	const silent = -1
	for _, tt := range []struct {
		name   string
		delays []time.Duration
		want   time.Duration // time to the answer; negative: none
		asked  int32
		busy   bool // no parallel attempts left
	}{
		{"all good", []time.Duration{0, 0}, 0, 1, false},
		{"one of two silent", []time.Duration{silent, 0}, 500 * time.Millisecond, 2, false},
		{"three of four silent", []time.Duration{silent, silent, silent, 0}, 1500 * time.Millisecond, 4, false},
		{"all slow", []time.Duration{3 * time.Second, 3 * time.Second}, 3 * time.Second, 2, false},
		{"all silent", []time.Duration{silent, silent}, -1, 2, false},
		{"slow, no parallel attempts left", []time.Duration{3 * time.Second, 0}, 3 * time.Second, 1, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ns := &scriptedNS{delays: map[string]time.Duration{}}
				var hint RootHint
				hint.Name = "ns.test."
				for i, d := range tt.delays {
					ip := "192.0.2." + string(rune('1'+i))
					hint.IPv4 = append(hint.IPv4, ip)
					ns.delays[ip+":53"] = d
				}
				r := NewResolver(Config{Timeout: 5 * time.Second, Hints: []RootHint{hint}}, nil, ns)
				r.shuffleIdx = uint64(len(tt.delays)) - 1 // starts with the first address

				if tt.busy {
					r.parallel.Store(maxParallelAttempts)
				}
				before := r.parallel.Load()
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				start := time.Now()
				resp, err := r.Resolve(ctx, "www.example.", protocol.TypeA)
				took := time.Since(start)
				if tt.want < 0 {
					if err == nil || took != 5*time.Second {
						t.Fatalf("got %v, %v after %v, want an error after 5s", resp, err, took)
					}
				} else if err != nil || len(resp.Answers) != 1 || took != tt.want {
					t.Fatalf("got %v, %v after %v, want an answer after %v", resp, err, took, tt.want)
				}
				synctest.Wait()
				if n := r.parallel.Load(); n != before {
					t.Errorf("%d parallel attempts counted after the end, want %d", n, before)
				}
				if n := ns.asked.Load(); n != tt.asked {
					t.Errorf("%d servers asked, want %d", n, tt.asked)
				}
				if n := ns.cancelled.Load(); tt.want >= 0 && n != tt.asked-1 {
					t.Errorf("%d of %d other queries ended with the answer", n, tt.asked-1)
				}
			})
		})
	}
}
