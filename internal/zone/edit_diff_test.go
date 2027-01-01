package zone

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/nothingdns/nothingdns/internal/protocol"
)

func TestEditHookReportsNetChange(t *testing.T) {
	m := NewManager()
	if err := m.CreateZone("e.test.", 300, &SOARecord{MName: "ns.x.", Refresh: 3600, Retry: 600, Expire: 86400, Minimum: 60}, []NSRecord{{NSDName: "ns.x."}}); err != nil {
		t.Fatal(err)
	}
	var got []RecordEdit
	m.SetEditHook(0, func(name string, e RecordEdit) {
		if name != "e.test." {
			t.Errorf("zone %q", name)
		}
		got = append(got, e)
	})
	serial := func() uint32 { soa, _ := m.SOA("e.test."); return soa.Serial }
	a := func(name string, ttl uint32, data string) RecordChange {
		return RecordChange{Name: name, Type: protocol.TypeA, TTL: ttl, RData: data}
	}
	rec := func(name string, ttl uint32, data string) Record {
		return Record{Name: name, Type: "A", TTL: ttl, RData: data}
	}
	w, v := "w.e.test.", "v.e.test."
	for i, step := range []struct {
		do             func() error
		added, removed []RecordChange
	}{
		{func() error { return m.AddRecord("e.test.", rec("w", 60, "192.0.2.1")) }, []RecordChange{a(w, 60, "192.0.2.1")}, nil},
		// The TTL of the whole set changes with a new member.
		{func() error { return m.AddRecord("E.test", rec("W", 90, "192.0.2.2")) },
			[]RecordChange{a(w, 90, "192.0.2.1"), a(w, 90, "192.0.2.2")}, []RecordChange{a(w, 60, "192.0.2.1")}},
		{func() error { return m.UpdateRecord("e.test.", "w", "A", "192.0.2.2", rec("w", 90, "192.0.2.3")) },
			[]RecordChange{a(w, 90, "192.0.2.3")}, []RecordChange{a(w, 90, "192.0.2.2")}},
		{func() error { return m.UpdateRecord("e.test.", "w", "A", "192.0.2.3", rec("v", 90, "192.0.2.3")) },
			[]RecordChange{a(v, 90, "192.0.2.3")}, []RecordChange{a(w, 90, "192.0.2.3")}},
		{func() error { return m.DeleteRecordData("e.test.", "w", "A", "192.0.2.1") }, nil, []RecordChange{a(w, 90, "192.0.2.1")}},
		{func() error { return m.DeleteRecord("e.test.", "v", "A") }, nil, []RecordChange{a(v, 90, "192.0.2.3")}},
	} {
		old, n := serial(), len(got)
		if err := step.do(); err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
		if len(got) != n+1 {
			t.Fatalf("step %d: %d reports", i, len(got)-n)
		}
		if want := (RecordEdit{OldSerial: old, NewSerial: serial(), Added: step.added, Removed: step.removed}); !reflect.DeepEqual(got[n], want) {
			t.Errorf("step %d:\n got %+v\nwant %+v", i, got[n], want)
		}
	}
	n := len(got)
	if m.AddRecord("e.test.", rec("a..b", 1, "192.0.2.1")) == nil || m.DeleteRecord("e.test.", "none", "A") == nil {
		t.Fatal("bad edit accepted")
	}
	refresh := uint32(4000)
	if _, err := m.UpdateSOA("e.test.", SOAUpdate{Refresh: &refresh}); err != nil {
		t.Fatal(err)
	}
	m.SetEditHook(50, func(string, RecordEdit) { t.Error("edit of a small zone reported") })
	if err := m.AddRecord("e.test.", rec("s", 60, "192.0.2.1")); err != nil {
		t.Fatal(err)
	}
	if len(got) != n {
		t.Errorf("a refused edit or an SOA change was reported: %+v", got[n:])
	}
}

// A secondary has records that differ only in spelling once.
func TestDiffRecordsComparesAsSent(t *testing.T) {
	r := func(data string) Record { return Record{Type: "AAAA", TTL: 60, RData: data} }
	for i, tc := range []struct {
		before, after  []Record
		removed, added int
	}{
		{[]Record{r("2001:db8::1"), r("2001:DB8:0::1")}, []Record{r("2001:db8::1")}, 0, 0},
		{[]Record{r("2001:db8::1")}, []Record{r("2001:DB8::1")}, 0, 0},
		{[]Record{r("2001:db8::1"), r("2001:DB8::1")}, nil, 1, 0},
		{nil, []Record{{Type: "SOA", RData: "a b 1 2 3 4 5"}}, 0, 0},
	} {
		removed, added := diffRecords(tc.before, tc.after)
		if len(removed) != tc.removed || len(added) != tc.added {
			t.Errorf("%d: removed %v, added %v", i, removed, added)
		}
	}
}

func BenchmarkEditJournalDiff(b *testing.B) {
	var set []Record
	for i := 0; i < 1000; i++ {
		set = append(set, Record{Type: "A", TTL: 60, RData: fmt.Sprintf("10.0.%d.%d", i/256, i%256)})
	}
	for b.Loop() {
		diffRecords(set[:999], set)
	}
}
