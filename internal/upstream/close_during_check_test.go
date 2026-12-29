package upstream

import (
	"net"
	"testing"
	"time"
)

// Close must not wait for a health check whose server does not answer: a
// shutdown and a reload waited for it, up to twice the query timeout (F1045).
func TestCloseDoesNotWaitForHealthCheck(t *testing.T) {
	// Accepts UDP packets and TCP connections and never answers.
	silent := func(t *testing.T) (string, <-chan struct{}) {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pc.Close() })
		asked := make(chan struct{})
		go func() {
			if _, _, err := pc.ReadFrom(make([]byte, 512)); err == nil {
				close(asked)
			}
		}()
		return pc.LocalAddr().String(), asked
	}
	check := func(t *testing.T, asked <-chan struct{}, closeFn func() error) {
		t.Helper()
		select {
		case <-asked:
		case <-time.After(5 * time.Second):
			t.Fatal("no health check was sent")
		}
		done := make(chan error, 1)
		go func() { done <- closeFn() }()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(time.Second):
			t.Fatal("Close waits for the health check in progress")
		}
	}
	t.Run("client", func(t *testing.T) {
		addr, asked := silent(t)
		c, err := NewClient(Config{Servers: []string{addr}, Timeout: 3 * time.Second, HealthCheck: 20 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		check(t, asked, c.Close)
	})
	t.Run("load balancer", func(t *testing.T) {
		addr, asked := silent(t)
		lb, err := NewLoadBalancer(LoadBalancerConfig{Servers: []string{addr}, Timeout: 3 * time.Second, HealthCheck: 20 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		check(t, asked, lb.Close)
	})
}
