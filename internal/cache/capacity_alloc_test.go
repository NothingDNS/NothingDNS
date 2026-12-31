package cache

import (
	"math"
	"runtime"
	"testing"
)

// cache.size is a limit. Room for all of it was reserved at once, so that a
// very large value used up the memory while the cache was still empty and the
// server did not start again.
func TestCapacityIsNotAllocatedUpFront(t *testing.T) {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	c := New(Config{Capacity: 1 << 22})
	c.Clear()
	runtime.ReadMemStats(&after)
	if n := after.TotalAlloc - before.TotalAlloc; n > 48<<20 {
		t.Errorf("an empty cache allocated %d MiB", n>>20)
	}
	if got := c.Stats().Capacity; got != 1<<22 {
		t.Errorf("capacity %d", got)
	}
}

func TestPerShardCapacityDoesNotOverflow(t *testing.T) {
	for total, want := range map[int]int{0: 1, 1: 1, numShards: 1, numShards + 1: 2, math.MaxInt: math.MaxInt/numShards + 1} {
		if got := perShardCapacity(total); got != want {
			t.Errorf("perShardCapacity(%d) = %d, want %d", total, got, want)
		}
	}
}
