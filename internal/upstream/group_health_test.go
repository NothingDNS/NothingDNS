package upstream

import (
	"net"
	"testing"
	"time"
)

// probeCounter is a DNS server on UDP that answers every query and signals it.
func probeCounter(t *testing.T) (addr string, port int, probes chan struct{}) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	probes = make(chan struct{}, 10000)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			probes <- struct{}{}
			buf[2] |= 0x80 // QR
			_, _ = pc.WriteTo(buf[:n], from)
		}
	}()
	return pc.LocalAddr().String(), pc.LocalAddr().(*net.UDPAddr).Port, probes
}

// anycast_groups[].health_check overrides upstream.health_check for the
// backends of that group only (F930).
func TestAnycastGroupHealthCheckInterval(t *testing.T) {
	const fast = 20 * time.Millisecond
	for _, tc := range []struct {
		name          string
		global        time.Duration
		groups        [2]string // health_check of each group
		probed        [2]bool
		serversProbed bool
	}{
		{"no override", fast, [2]string{"", ""}, [2]bool{true, true}, true},
		{"override equal to global", fast, [2]string{"20ms", ""}, [2]bool{true, true}, true},
		{"zero means global", fast, [2]string{"0s", ""}, [2]bool{true, true}, true},
		{"shorter", time.Hour, [2]string{"20ms", ""}, [2]bool{true, false}, false},
		{"longer", fast, [2]string{"1h", ""}, [2]bool{false, true}, true},
		{"each its own", time.Hour, [2]string{"20ms", "30ms"}, [2]bool{true, true}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			standalone, _, standaloneProbes := probeCounter(t)
			cfg := LoadBalancerConfig{Servers: []string{standalone}, Strategy: "random", Timeout: time.Second, HealthCheck: tc.global}
			var probes [2]chan struct{}
			for i, interval := range tc.groups {
				var port int
				_, port, probes[i] = probeCounter(t)
				cfg.AnycastGroups = append(cfg.AnycastGroups, AnycastGroupConfig{
					AnycastIP: []string{"192.0.2.1", "192.0.2.2"}[i], HealthCheck: interval,
					Backends: []AnycastBackendConfig{{PhysicalIP: "127.0.0.1", Port: port, Weight: 1}},
				})
			}
			lb, err := NewLoadBalancer(cfg)
			if err != nil {
				t.Fatal(err)
			}
			// Several rounds of every target that is due: by then any other
			// target would have been probed too if it shared their ticker.
			await := func(what string, c chan struct{}) {
				for range 5 {
					select {
					case <-c:
					case <-time.After(10 * time.Second):
						t.Fatalf("%s was not probed", what)
					}
				}
			}
			if tc.serversProbed {
				await("standalone server", standaloneProbes)
			}
			for i, want := range tc.probed {
				if want {
					await(cfg.AnycastGroups[i].AnycastIP, probes[i])
				}
			}
			if err := lb.Close(); err != nil { // waits for every check loop
				t.Fatal(err)
			}
			for i, want := range tc.probed {
				if n := len(probes[i]); !want && n != 0 {
					t.Errorf("%s probed %d times, want 0", cfg.AnycastGroups[i].AnycastIP, n)
				}
			}
			if n := len(standaloneProbes); !tc.serversProbed && n != 0 {
				t.Errorf("standalone server probed %d times, want 0", n)
			}
		})
	}
}
