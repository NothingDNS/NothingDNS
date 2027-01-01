package transfer

import (
	"testing"

	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/zone"
)

// An API edit can be journaled before a dynamic update that was made earlier.
func TestRecordChangeKeepsSerialOrder(t *testing.T) {
	z := &zone.Zone{Origin: "o.test.", SOA: &zone.SOARecord{MName: "ns.", RName: "a.", Serial: 4}, Records: map[string][]zone.Record{}}
	s := NewIXFRServer(NewAXFRServer(map[string]*zone.Zone{"o.test.": z}))
	add := func(from, to uint32, name string) {
		s.RecordChange("o.test.", from, to, []zone.RecordChange{{Name: name, Type: protocol.TypeA, TTL: 60, RData: "192.0.2.1"}}, nil)
	}
	add(1, 2, "a.o.test.")
	add(3, 4, "c.o.test.")
	add(2, 3, "b.o.test.")
	rrs, err := s.generateIncrementalIXFR(z, 1)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, rr := range rrs {
		if rr.Type == protocol.TypeA {
			names = append(names, rr.Name.String())
		}
	}
	if len(names) != 3 || names[0] != "a.o.test." || names[1] != "b.o.test." || names[2] != "c.o.test." {
		t.Errorf("changes %v", names)
	}
	// The end of the journal is serial 4, not that of the last entry to come.
	s.DropStaleJournals(map[string]uint32{"o.test.": 3})
	if _, err := s.generateIncrementalIXFR(z, 1); err == nil {
		t.Error("the journal was kept after the zone went back to serial 3")
	}
}
