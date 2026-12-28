package zone

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/nothingdns/nothingdns/internal/storage"
)

type unsavedEnv struct {
	t        *testing.T
	data, zd string
	m        *Manager
	kv       *KVPersistence
}

func newUnsavedEnv(t *testing.T) *unsavedEnv {
	t.Helper()
	dir := t.TempDir()
	e := &unsavedEnv{t: t, data: filepath.Join(dir, "data"), zd: filepath.Join(dir, "zones"), m: NewManager()}
	for _, d := range []string{e.data, e.zd} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	e.m.SetZoneDir(e.zd)
	e.kv = NewKVPersistence(e.m, e.open())
	e.kv.Enable()
	return e
}

func (e *unsavedEnv) open() *storage.KVStore {
	e.t.Helper()
	s, err := storage.OpenKVStore(e.data)
	if err != nil {
		e.t.Fatal(err)
	}
	return s
}

// A file in the directory's place makes every write in it fail, for root too.
func (e *unsavedEnv) breakDir(dir string) {
	e.t.Helper()
	if err := os.Rename(dir, dir+".away"); err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(dir, nil, 0o600); err != nil {
		e.t.Fatal(err)
	}
}

func (e *unsavedEnv) repairDir(dir string) {
	e.t.Helper()
	if err := os.Remove(dir); err != nil {
		e.t.Fatal(err)
	}
	if err := os.Rename(dir+".away", dir); err != nil {
		e.t.Fatal(err)
	}
}

func (e *unsavedEnv) create(name string) {
	e.t.Helper()
	soa := &SOARecord{MName: "ns1." + name, RName: "h." + name, Serial: 1, Refresh: 3600, Retry: 600, Expire: 86400, Minimum: 60, TTL: 60}
	if err := e.m.CreateZone(name, 60, soa, []NSRecord{{NSDName: "ns1." + name, TTL: 60}}); err != nil {
		e.t.Fatal(err)
	}
}

func (e *unsavedEnv) want(when string, want ...string) {
	e.t.Helper()
	if got := e.m.Unsaved(); !slices.Equal(got, want) {
		e.t.Errorf("%s: EXPECTED unsaved %v ACTUAL %v", when, want, got)
	}
}

// stored reports how a new process finds the zone in the database.
func (e *unsavedEnv) stored(name string) (found, fileBacked bool) {
	e.t.Helper()
	m := NewManager()
	kv := NewKVPersistence(m, e.open())
	kv.enabled = true
	_, fileBacked, found, err := kv.LoadStoredZone(name)
	if err != nil {
		e.t.Fatal(err)
	}
	return found, fileBacked
}

// A zone created while zone_dir cannot be written is only in the database.
// Flagged there as the backup of a file, it was not restored at the next start
// (F1020).
func TestCreatedZoneWithoutFileIsNotFileBacked(t *testing.T) {
	e := newUnsavedEnv(t)
	e.create("ok.example.") // control
	e.breakDir(e.zd)
	e.create("new.example.")
	e.want("database has it")
	for name, wantBacked := range map[string]bool{"ok.example.": true, "new.example.": false} {
		if found, backed := e.stored(name); !found || backed != wantBacked {
			t.Errorf("%s: EXPECTED stored, file-backed=%v ACTUAL stored=%v file-backed=%v", name, wantBacked, found, backed)
		}
	}

	e.repairDir(e.zd)
	e.m.SaveUnsaved()
	if _, err := os.Stat(filepath.Join(e.zd, "new.example.zone")); err != nil {
		t.Errorf("file after the repair: %v", err)
	}
	if _, backed := e.stored("new.example."); !backed {
		t.Error("after the file was written: EXPECTED file-backed")
	}
}

// A change that neither the file nor the database could take is reported, and
// written once the disk works again (F1021).
func TestUnsavedZonesAreSavedLater(t *testing.T) {
	e := newUnsavedEnv(t)
	for _, name := range []string{"a.example.", "b.example.", "gone.example."} {
		e.create(name)
	}
	e.want("control")
	add := func(z, ip string) {
		t.Helper()
		if err := e.m.AddRecord(z, Record{Name: "x." + z, Type: "A", TTL: 60, RData: ip}); err != nil {
			t.Fatal(err)
		}
	}

	e.breakDir(e.data)
	add("b.example.", "192.0.2.1")
	e.want("the file has the change")

	if err := e.m.DeleteZone("gone.example."); err != nil {
		t.Fatal(err)
	}
	e.want("deletion not in the database", "gone.example.")

	e.breakDir(e.zd)
	add("a.example.", "192.0.2.2")
	e.create("new.example.")
	e.want("nothing can be written", "a.example.", "gone.example.", "new.example.")
	if saved := e.m.SaveUnsaved(); len(saved) != 0 {
		t.Errorf("still broken: EXPECTED nothing saved ACTUAL %v", saved)
	}

	e.repairDir(e.data)
	if saved := e.m.SaveUnsaved(); !slices.Equal(saved, []string{"a.example.", "gone.example.", "new.example."}) {
		t.Errorf("database repaired: ACTUAL saved %v", saved)
	}
	e.want("database repaired")
	if found, _ := e.stored("gone.example."); found {
		t.Error("deleted zone is still in the database")
	}
	if found, backed := e.stored("new.example."); !found || backed {
		t.Errorf("new zone: EXPECTED stored, not file-backed ACTUAL %v %v", found, backed)
	}
	e.repairDir(e.zd)
}

// Deleting a zone the database has no copy of is not a failure.
func TestDeleteZoneWithoutDatabaseCopy(t *testing.T) {
	e := newUnsavedEnv(t)
	e.m.LoadZone(NewZone("config.example."), "")
	e.create("other.example.")
	if err := e.m.DeleteZone("config.example."); err != nil {
		t.Fatal(err)
	}
	e.want("after the deletion")
}

// Without a database only a zone file keeps a change.
func TestUnsavedWithoutDatabase(t *testing.T) {
	m := NewManager()
	dir := t.TempDir()
	z := NewZone("file.example.")
	z.SOA = &SOARecord{MName: "ns.file.example.", RName: "h.file.example.", Serial: 1}
	m.LoadZone(z, filepath.Join(dir, "f.zone"))
	m.LoadZone(NewZone("memory.example."), "")
	for _, name := range []string{"file.example.", "memory.example."} {
		if err := m.AddRecord(name, Record{Name: "x." + name, Type: "A", TTL: 60, RData: "192.0.2.1"}); err != nil {
			t.Fatal(err)
		}
	}
	if got := m.Unsaved(); !slices.Equal(got, []string{"memory.example."}) {
		t.Errorf("EXPECTED memory.example. ACTUAL %v", got)
	}
	m.SaveUnsaved()
}
