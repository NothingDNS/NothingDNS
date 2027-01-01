package zone

import (
	"fmt"
	"strings"

	"github.com/nothingdns/nothingdns/internal/protocol"
)

// RecordEdit is the net record change of one edit made through the Manager's
// record methods, as an IXFR journal needs it. The SOA is not part of it.
type RecordEdit struct {
	OldSerial, NewSerial uint32
	Added, Removed       []RecordChange
}

// SetEditHook registers hook, which is called after each record edit (AddRecord,
// DeleteRecord, DeleteRecordData, UpdateRecord), before the mutation hook and
// without a lock held. Concurrent edits of a zone can be reported in another
// order than they were made; the serials tell. Changes of other kinds (SOA
// fields, loaded or replaced zones) are not reported, so a consumer has to
// notice the gap between the serials. Edits of a zone with fewer than minNames
// owner names are not reported either.
func (m *Manager) SetEditHook(minNames int, hook func(zoneName string, edit RecordEdit)) {
	m.editHook.Store(&editHook{minNames: minNames, call: hook})
}

type editHook struct {
	minNames int
	call     func(zoneName string, edit RecordEdit)
}

// pendingEdit collects one edit: start it before the records change, finish it
// after the serial did, both under the zone's lock, and report it after the
// lock was released. A nil *pendingEdit does nothing.
type pendingEdit struct {
	hook   func(string, RecordEdit)
	before map[string][]Record
	edit   RecordEdit
	ok     bool
}

func (m *Manager) startEdit(z *Zone, owners ...string) *pendingEdit {
	hook := m.editHook.Load()
	if hook == nil || z.SOA == nil || len(z.Records) < hook.minNames {
		return nil
	}
	e := &pendingEdit{hook: hook.call, before: make(map[string][]Record, len(owners))}
	e.edit.OldSerial = z.SOA.Serial
	for _, owner := range owners {
		e.before[owner] = append([]Record(nil), z.Records[owner]...)
	}
	return e
}

func (e *pendingEdit) finish(z *Zone) {
	if e == nil || z.SOA == nil || z.SOA.Serial == e.edit.OldSerial {
		return
	}
	e.edit.NewSerial = z.SOA.Serial
	for owner, before := range e.before {
		removed, added := diffRecords(before, z.Records[owner])
		for _, r := range removed {
			e.edit.Removed = append(e.edit.Removed, recordChange(owner, r))
		}
		for _, r := range added {
			e.edit.Added = append(e.edit.Added, recordChange(owner, r))
		}
	}
	e.ok = true
}

func (e *pendingEdit) report(zoneName string) {
	if e != nil && e.ok {
		e.hook(zoneName, e.edit)
	}
}

func recordChange(owner string, r Record) RecordChange {
	return RecordChange{Name: owner, Type: protocol.RecordTypeFromText(r.Type), TTL: r.TTL, RData: r.RData}
}

// diffRecords returns what a secondary has to delete and to add to get from
// before to after, two states of one owner name. Records are compared as they
// are sent: a secondary holds equal ones once (RFC 2181 §5), so a record that
// was stored twice in different spellings is not deleted while one is left.
func diffRecords(before, after []Record) (removed, added []Record) {
	keys := func(records []Record) ([]string, map[string]bool) {
		list, set := make([]string, len(records)), make(map[string]bool, len(records))
		for i, r := range records {
			if !strings.EqualFold(r.Type, "SOA") {
				list[i] = wireKey(r)
				set[list[i]] = true
			}
		}
		return list, set
	}
	old, inOld := keys(before)
	cur, inCur := keys(after)
	pick := func(records []Record, list []string, other map[string]bool) []Record {
		var out []Record
		seen := make(map[string]bool)
		for i, k := range list {
			if k != "" && !other[k] && !seen[k] {
				seen[k] = true
				out = append(out, records[i])
			}
		}
		return out
	}
	return pick(before, old, inCur), pick(after, cur, inOld)
}

// wireKey identifies the type, TTL and RDATA octets of r.
func wireKey(r Record) string {
	head := fmt.Sprintf("%d %d ", protocol.RecordTypeFromText(r.Type), r.TTL)
	if rd := protocol.ParseRDataText(r.Type, r.RData); rd != nil {
		buf := make([]byte, rd.Len())
		if n, err := rd.Pack(buf, 0); err == nil {
			return head + string(buf[:n])
		}
	}
	return head + "text " + r.RData
}
