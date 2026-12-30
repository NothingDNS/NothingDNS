package cache

import (
	"sort"
	"testing"
	"time"
)

// InvalidateName removes the entries of exactly one name (every type, DNSSEC
// or not), reports the keys it removed, and tells the cluster callback about
// each one. Other names, including its subdomains, stay.
func TestInvalidateNameRemovesOnlyThatName(t *testing.T) {
	c := New(Config{Capacity: 100, MinTTL: time.Second, MaxTTL: time.Hour, DefaultTTL: 5 * time.Minute, NegativeTTL: 5 * time.Minute})
	set := func(name string, qtype uint16, do bool) string {
		key := MakeKey(name, qtype, do)
		c.SetNegativeWithTTL(key, 3, 300)
		return key
	}
	target := []string{
		set("a.example.", 1, false), set("a.example.", 28, false), set("a.example.", 1, true),
	}
	keep := []string{
		set("b.example.", 1, false), set("sub.a.example.", 1, false), set("xa.example.", 1, false),
	}

	if got := c.Size(); got != len(target)+len(keep) {
		t.Fatalf("setup: %d entries cached, want %d", got, len(target)+len(keep))
	}

	var notified []string
	c.SetInvalidateFunc(func(key string) { notified = append(notified, key) })

	removed := c.InvalidateName("A.Example") // case and trailing dot do not matter
	sort.Strings(removed)
	sort.Strings(target)
	if len(removed) != len(target) {
		t.Fatalf("removed %v, want %v", removed, target)
	}
	for i := range target {
		if removed[i] != target[i] {
			t.Fatalf("removed %v, want %v", removed, target)
		}
	}
	for _, k := range target {
		if c.Get(k) != nil {
			t.Errorf("%s is still cached", k)
		}
	}
	for _, k := range keep {
		if c.Get(k) == nil {
			t.Errorf("%s was removed", k)
		}
	}
	if len(notified) != len(target) {
		t.Errorf("cluster callback saw %d keys, want %d", len(notified), len(target))
	}
	if got := c.InvalidateName(""); got != nil {
		t.Errorf("empty name removed %v", got)
	}
}

func TestInvalidateNameRoot(t *testing.T) {
	c := New(DefaultConfig())
	ns, soa := MakeKey(".", 2, false), MakeKey(".", 6, true)
	child := MakeKey("example.", 2, false)
	for _, key := range []string{ns, soa, child, "opaque"} {
		c.SetNegative(key, 0)
	}
	if got := c.InvalidateName("."); len(got) != 2 {
		t.Fatalf("root flush removed %v, want both root keys", got)
	}
	if c.Get(ns) != nil || c.Get(soa) != nil || c.Get(child) == nil || c.Get("opaque") == nil {
		t.Fatal("root flush must remove only the root entries")
	}
}

func TestInvalidateASCIIOnlyCaseFolding(t *testing.T) {
	c := New(DefaultConfig())
	for _, flush := range []func(string) []string{c.InvalidateName, c.InvalidatePattern} {
		key := MakeKey("K.example.", 1, false)
		c.SetNegative(key, 3)
		if got := flush("K.example."); len(got) != 0 {
			t.Errorf("ASCII flush removed Kelvin sign key %q", got)
		}
		if got := flush("K.EXAMPLE."); len(got) != 1 || got[0] != key {
			t.Errorf("exact flush returned %q, want %q", got, key)
		}
	}
}
