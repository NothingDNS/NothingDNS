package upstream

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

type queryCounts struct {
	mu sync.Mutex
	n  map[string]int
}

func (q *queryCounts) add(address string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.n == nil {
		q.n = map[string]int{}
	}
	q.n[address]++
}

// F925: the observer names each server asked, a failed one included; health
// checks and targets passed over for an open breaker are not reported.
func TestObserveQueries(t *testing.T) {
	good, stop := failoverMockServer(t)
	defer stop()
	dead := deadUpstreamAddr(t)
	want := fmt.Sprint(map[string]int{dead: 1, good: 1})

	t.Run("client failover", func(t *testing.T) {
		c := newFailoverTestClient(t, "fastest", dead, good)
		c.servers[0].latency, c.servers[1].latency = time.Microsecond, time.Second
		var got queryCounts
		c.ObserveQueries(got.add)
		if _, err := c.Query(newTestQuery2(1)); err != nil {
			t.Fatal(err)
		}
		c.checkHealth()
		if fmt.Sprint(got.n) != want {
			t.Fatalf("observed %v, want %v", got.n, want)
		}
	})

	t.Run("load balancer failover", func(t *testing.T) {
		refused := deadUpstreamAddr(t)
		lb := newFailoverTestLB([]*Server{
			{Address: dead, healthy: true, latency: time.Microsecond},
			{Address: refused, healthy: true, latency: time.Millisecond},
			{Address: good, healthy: true, latency: time.Second},
		}, Fastest)
		openBreaker(lb, refused)
		var got queryCounts
		lb.ObserveQueries(got.add)
		if _, err := lb.Query(newTestQuery2(2)); err != nil {
			t.Fatal(err)
		}
		lb.checkHealth()
		if fmt.Sprint(got.n) != want {
			t.Fatalf("observed %v, want %v", got.n, want)
		}
	})
}
