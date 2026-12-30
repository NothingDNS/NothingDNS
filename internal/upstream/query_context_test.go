package upstream

import (
	"context"
	"testing"
	"testing/synctest"
)

func TestPreCanceledQueryDoesNotStartForwarding(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		client, lb := new(Client), new(LoadBalancer)
		msg := newTestQuery2(1)
		defer msg.Release()
		if _, err := client.QueryContext(ctx, msg); err != context.Canceled {
			t.Errorf("client returned %v", err)
		}
		if _, err := lb.QueryContext(ctx, msg); err != context.Canceled {
			t.Errorf("load balancer returned %v", err)
		}
		// Let any mistakenly launched query finish before inspecting the counters.
		synctest.Wait()
		c, _, _ := client.Stats()
		b, _, _ := lb.Stats()
		if c != 0 || b != 0 {
			t.Errorf("already canceled, but client started %d queries and load balancer started %d", c, b)
		}
	})
}
