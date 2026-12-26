package upstream

import (
	"testing"
	"time"
)

func newFailoverTestClient(t *testing.T, strategy string, addrs ...string) *Client {
	t.Helper()
	c, err := NewClient(Config{Servers: addrs, Strategy: strategy, Timeout: 2 * time.Second, HealthCheck: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// F920: a server stays "healthy" until its third consecutive failure, and
// Client.Query returned the error of the one server it had selected although
// another healthy server was configured.
func TestClientQueryFailsOverToHealthyServer(t *testing.T) {
	good, stop := failoverMockServer(t)
	defer stop()

	for _, strategy := range []string{"random", "round_robin", "fastest"} {
		t.Run(strategy, func(t *testing.T) {
			c := newFailoverTestClient(t, strategy, deadUpstreamAddr(t), good)
			c.servers[0].latency = time.Microsecond
			c.servers[1].latency = time.Second
			for i := 1; i <= 4; i++ {
				resp, err := c.Query(newTestQuery2(uint16(i)))
				if err != nil {
					t.Fatalf("query %d failed although a healthy server is configured: %v", i, err)
				}
				resp.Release()
			}
			if total, failed, responses := c.Stats(); total != 4 || failed != 0 || responses != 4 {
				t.Fatalf("stats = %d/%d/%d, want 4 queries, 0 failed, 4 responses", total, failed, responses)
			}
		})
	}
}

// When both servers fail, the query counts as one failure and each server
// gets one strike (F92).
func TestClientQueryFailoverCountsOneStrikePerServer(t *testing.T) {
	c := newFailoverTestClient(t, "round_robin", deadUpstreamAddr(t), deadUpstreamAddr(t))
	if _, err := c.Query(newTestQuery2(1)); err == nil {
		t.Fatal("query to two dead servers succeeded")
	}
	if total, failed, responses := c.Stats(); total != 1 || failed != 1 || responses != 0 {
		t.Fatalf("stats = %d/%d/%d, want 1/1/0", total, failed, responses)
	}
	for i, s := range c.servers {
		if s.failCount != 1 {
			t.Fatalf("server %d failCount = %d, want 1", i, s.failCount)
		}
	}
}
