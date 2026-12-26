package main

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/server"
	"github.com/nothingdns/nothingdns/internal/transfer"
	"github.com/nothingdns/nothingdns/internal/zone"
)

type axfrCounter struct {
	server.Handler
	axfr, soa atomic.Int32
}

func (c *axfrCounter) ServeDNS(w server.ResponseWriter, m *protocol.Message) {
	switch m.Questions[0].QType {
	case protocol.TypeAXFR:
		c.axfr.Add(1)
	case protocol.TypeSOA:
		c.soa.Add(1)
	}
	c.Handler.ServeDNS(w, m)
}

// F952 against this server's own pipeline: an unchanged zone is confirmed by
// its SOA, also when the transfers are signed.
func TestSlaveRefreshSOACheckAgainstOwnServer(t *testing.T) {
	for _, keyed := range []bool{false, true} {
		t.Run(fmt.Sprintf("keyed=%v", keyed), func(t *testing.T) {
			h := newTestHandler()
			apex := zone.Record{Name: "example.com.", Type: "SOA", TTL: 300, RData: "ns1.example.com. h.example.com. 2 3600 600 86400 300"}
			addZoneRecords(t, h, "example.com.", []zone.Record{apex})
			opts := []transfer.AXFRServerOption{transfer.WithAllowList([]string{"127.0.0.0/8"})}
			cfg := transfer.SlaveZoneConfig{ZoneName: "example.com.", TransferType: "axfr", Timeout: 5 * time.Second}
			keys := transfer.NewKeyStore()
			if keyed {
				h.transfer.AXFRKeys = newManagedKeyStore()
				h.transfer.AXFRKeys.store.AddKey(tmTSIGKey())
				opts = append(opts, transfer.WithKeyStore(h.transfer.AXFRKeys.store))
				keys.AddKey(tmTSIGKey())
				cfg.TSIGKeyName = tmTSIGKey().Name
			}
			h.transfer.AXFRServer = transfer.NewAXFRServer(map[string]*zone.Zone{"example.com.": xfrTSIGZone(0)}, opts...)
			count := &axfrCounter{Handler: h}
			srv := server.NewTCPServerWithWorkers("127.0.0.1:0", count, 1)
			if err := srv.Listen(); err != nil {
				t.Fatal(err)
			}
			go func() { _ = srv.Serve() }()
			t.Cleanup(func() { _ = srv.Stop() })
			cfg.Masters = []string{srv.Addr().String()}

			timers := make(chan func(), 8)
			next := func() func() {
				select {
				case f := <-timers:
					return f
				case <-time.After(10 * time.Second):
					t.Fatal("no timer armed")
					return nil
				}
			}
			sm := transfer.NewSlaveManager(keys)
			sm.SetClock(time.Now, func(_ time.Duration, f func()) func() bool { timers <- f; return func() bool { return true } })
			t.Cleanup(sm.Stop)
			if err := sm.AddSlaveZone(cfg); err != nil {
				t.Fatal(err)
			}
			refresh := next()
			if got := sm.GetSlaveZone("example.com.").GetLastSerial(); got != 2 || count.axfr.Load() != 1 {
				t.Fatalf("initial load: serial %d after %d transfers, want 2 after 1", got, count.axfr.Load())
			}
			refresh()
			next()
			if count.axfr.Load() != 1 || count.soa.Load() != 1 {
				t.Fatalf("unchanged zone: %d transfers and %d SOA queries, want 1 and 1", count.axfr.Load(), count.soa.Load())
			}
		})
	}
}
