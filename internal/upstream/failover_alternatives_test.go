package upstream

import (
	"net"
	"strconv"
	"testing"
	"time"
)

func anycastBackendAt(t *testing.T, addr string) *AnycastBackend {
	t.Helper()
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}
	return &AnycastBackend{PhysicalIP: host, Port: port}
}

// openBreaker trips the circuit breaker of address without touching the
// server's health, the state left when a health check succeeds before the
// breaker's reset timeout has passed.
func openBreaker(lb *LoadBalancer, address string) {
	cb := lb.getOrCreateCircuitBreaker(address)
	for i := 0; i < cb.failureLimit; i++ {
		cb.recordFailure()
	}
}

// F921: an open circuit breaker ended the query instead of moving on to
// another target, both for the selected target and for the failover target.
func TestLoadBalancerOpenBreakerMovesToAnotherTarget(t *testing.T) {
	good, stop := failoverMockServer(t)
	defer stop()
	dead1, dead2 := deadUpstreamAddr(t), deadUpstreamAddr(t)

	t.Run("selected target", func(t *testing.T) {
		lb := newFailoverTestLB([]*Server{
			{Address: dead1, healthy: true, latency: time.Microsecond},
			{Address: good, healthy: true, latency: time.Second},
		}, Fastest)
		openBreaker(lb, dead1)
		if _, err := lb.Query(newTestQuery2(1)); err != nil {
			t.Fatalf("query failed although another healthy server is configured: %v", err)
		}
		if n := lb.servers[0].failCount; n != 0 {
			t.Fatalf("failCount = %d for a server that was not asked, want 0", n)
		}
	})

	t.Run("failover target", func(t *testing.T) {
		lb := newFailoverTestLB([]*Server{
			{Address: dead1, healthy: true, latency: time.Microsecond},
			{Address: dead2, healthy: true, latency: time.Millisecond},
			{Address: good, healthy: true, latency: time.Second},
		}, Fastest)
		openBreaker(lb, dead2)
		if _, err := lb.Query(newTestQuery2(2)); err != nil {
			t.Fatalf("query failed although a third healthy server is configured: %v", err)
		}
	})

	t.Run("every breaker open", func(t *testing.T) {
		lb := newFailoverTestLB([]*Server{
			{Address: dead1, healthy: true},
			{Address: good, healthy: true},
		}, Fastest)
		openBreaker(lb, dead1)
		openBreaker(lb, good)
		if _, err := lb.Query(newTestQuery2(3)); err == nil {
			t.Fatal("query succeeded with every circuit breaker open")
		}
	})
}

// F922: failover chose the anycast group before leaving out the backend that
// failed, so it could settle on that backend's own group and miss a healthy
// backend in another one. Map iteration order varies, hence the repetition.
func TestLoadBalancerFailsOverToAnotherAnycastGroup(t *testing.T) {
	good, stop := failoverMockServer(t)
	defer stop()
	dead, down := deadUpstreamAddr(t), deadUpstreamAddr(t)

	for _, downSibling := range []bool{false, true} {
		for i := 0; i < 50; i++ {
			g1 := NewAnycastGroup("10.0.0.1", time.Minute, time.Second)
			g2 := NewAnycastGroup("10.0.0.2", time.Minute, time.Second)
			failed, live := anycastBackendAt(t, dead), anycastBackendAt(t, good)
			if err := g1.AddBackend(failed); err != nil {
				t.Fatal(err)
			}
			if downSibling {
				sibling := anycastBackendAt(t, down)
				if err := g1.AddBackend(sibling); err != nil {
					t.Fatal(err)
				}
				sibling.healthy = false
			}
			if err := g2.AddBackend(live); err != nil {
				t.Fatal(err)
			}
			lb := newFailoverTestLB(nil, RoundRobin)
			lb.anycastGroups = map[string]*AnycastGroup{g1.AnycastIP: g1, g2.AnycastIP: g2}

			target, err := lb.selectTargetExcluding(failed.Address())
			if err != nil || target.Backend != live {
				t.Fatalf("downSibling=%v: failover target = %+v err=%v, want the healthy backend of the other group", downSibling, target, err)
			}
		}
	}
}
