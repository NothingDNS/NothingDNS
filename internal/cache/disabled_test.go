package cache

import (
	"testing"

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
