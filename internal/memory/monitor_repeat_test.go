package memory

import (
	"runtime"
	"testing"
)

// ballast stands in for a cache whose size the test decides.
type ballast struct {
	data           []byte
	evicts, clears int
}

func (b *ballast) Evict(int) { b.evicts++ }
func (b *ballast) Clear()    { b.data = nil; b.clears++ }

// A cache that refills between two checks is cleared again, although usage
// was critical at both (F938). When clearing does not bring usage down, the
// cache is not the cause and is cleared only once.
func TestMonitorClearsRefilledCache(t *testing.T) {
	const mb = 1 << 20
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	for _, tc := range []struct {
		name  string
		limit uint64
		want  int
	}{
		{"cache over the limit", ms.HeapAlloc + 60*mb, 4},
		{"other memory over the limit", 1, 1},
	} {
		b := &ballast{}
		m := NewMonitor(Config{LimitBytes: tc.limit}, b)
		for range 4 {
			b.data = make([]byte, 100*mb)
			m.check()
			if m.State() != StateCritical {
				t.Fatalf("%s: state %v", tc.name, m.State())
			}
		}
		if b.clears != tc.want {
			t.Errorf("%s: %d clears in 4 checks, want %d", tc.name, b.clears, tc.want)
		}
	}
}

// A lasting warning evicts once.
func TestMonitorWarningEvictsOnce(t *testing.T) {
	b := &ballast{}
	m := NewMonitor(Config{LimitBytes: 1 << 40, WarningPct: 1e-9, CriticalPct: 100}, b)
	m.check()
	m.check()
	if m.State() != StateWarning || b.evicts != 1 || b.clears != 0 {
		t.Fatalf("state %v, %d evictions, %d clears", m.State(), b.evicts, b.clears)
	}
}
