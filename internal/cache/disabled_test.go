package cache

import (
	"testing"
	"time"

	"github.com/nothingdns/nothingdns/internal/protocol"
)

// cache.enabled: false stores nothing (F983).
func TestDisabledCacheStoresNothing(t *testing.T) {
	name, err := protocol.ParseName("a.test.")
	if err != nil {
		t.Fatal(err)
	}
	msg := &protocol.Message{Answers: []*protocol.ResourceRecord{{Name: name, Type: protocol.TypeA, Class: protocol.ClassIN, TTL: 60, Data: &protocol.RDataA{}}}}
	fill := func(c *Cache) {
		c.Set("a", msg, 60)
		c.SetAuthoritative("b", msg, 60)
		c.SetNegative("c", protocol.RcodeNameError)
		c.SetNegativeMessage("d", protocol.RcodeNameError, msg, 60)
		c.OnPrefetchComplete("e", msg, 60)
	}
	cfg := DefaultConfig()
	c := New(cfg)
	fill(c)
	if c.Size() != 5 {
		t.Fatalf("control: %d entries, want 5", c.Size())
	}
	saved := c.Save()

	cfg.Disabled = true
	c.UpdateConfig(cfg) // a reload that turns it off
	if c.Size() != 0 {
		t.Errorf("turned off: %d entries kept", c.Size())
	}
	fill(c)
	if n := c.Load(saved); n != 0 || c.Size() != 0 {
		t.Errorf("off: %d entries stored, %d restored", c.Size(), n)
	}

	cfg.Disabled = false
	c.UpdateConfig(cfg)
	fill(c)
	if c.Size() != 5 {
		t.Errorf("turned on again: %d entries, want 5", c.Size())
	}
}

type gatedAddress struct {
	protocol.RDataA
	started, resume chan struct{}
}

func (a *gatedAddress) Copy() protocol.RData {
	close(a.started)
	<-a.resume
	return a.RDataA.Copy()
}

type gatedClock struct {
	started, resume chan struct{}
}

func (g gatedClock) Now() time.Time {
	close(g.started)
	<-g.resume
	return time.Unix(100, 0)
}

func TestDisableDuringCacheWrite(t *testing.T) {
	for _, mode := range []string{"forwarded", "authoritative", "prefetch", "negative"} {
		t.Run(mode, func(t *testing.T) {
			cfg := DefaultConfig()
			c := New(cfg)
			started, resume, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
			addr := &gatedAddress{started: started, resume: resume}
			msg := &protocol.Message{Answers: []*protocol.ResourceRecord{{Type: protocol.TypeA, TTL: 60, Data: addr}}}
			go func() {
				defer close(done)
				switch mode {
				case "forwarded":
					c.Set("key", msg, 60)
				case "authoritative":
					c.SetAuthoritative("key", msg, 60)
				case "prefetch":
					c.OnPrefetchComplete("key", msg, 60)
				case "negative":
					c.setClockForTest(gatedClock{started, resume})
					c.SetNegative("key", protocol.RcodeNameError)
				}
			}()
			<-started
			cfg.Disabled = true
			c.UpdateConfig(cfg)
			close(resume)
			<-done
			if got := c.Size(); got != 0 {
				t.Fatalf("disabled cache retained %d entries", got)
			}
		})
	}
}
