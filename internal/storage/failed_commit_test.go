package storage

import (
	"os"
	"path/filepath"
	"testing"
)

// A commit that fails while the data directory is away (an unmounted volume)
// must not make the store forget what it holds: the state was read back from
// disk, a missing file counted as an empty store, and the next commit after the
// directory was back wrote that over every other zone (F1022).
func TestFailedCommitKeepsStoreContents(t *testing.T) {
	for _, mode := range []string{"directory away", "file in its place"} {
		t.Run(mode, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "data")
			s, err := OpenKVStore(dir)
			if err != nil {
				t.Fatal(err)
			}
			zs := NewZoneStore(s)
			save := func(name string) error {
				return zs.SaveZone(name, ZoneMeta{Origin: name}, map[string][]StoredRecord{name: {{Name: name, Type: "A", RData: "192.0.2.1"}}})
			}
			for _, name := range []string{"a.example.", "b.example."} {
				if err := save(name); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Rename(dir, dir+".away"); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(dir, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if mode == "directory away" {
				// No parent to create it in either.
				_ = os.Remove(dir)
			}
			failed := save("c.example.")
			if mode != "directory away" && failed == nil {
				t.Fatal("control: EXPECTED the commit to fail")
			}
			names, err := zs.ListZones()
			want := 2
			if failed == nil {
				want = 3
			}
			if err != nil || len(names) != want {
				t.Errorf("after the commit (error %v): EXPECTED %d zones ACTUAL %v %v", failed, want, names, err)
			}
			_ = os.RemoveAll(dir)
			if err := os.Rename(dir+".away", dir); err != nil {
				t.Fatal(err)
			}
			if err := save("d.example."); err != nil {
				t.Fatal(err)
			}
			reopened, err := OpenKVStore(dir)
			if err != nil {
				t.Fatal(err)
			}
			names, err = NewZoneStore(reopened).ListZones()
			if err != nil || len(names) != want+1 {
				t.Errorf("after the directory is back: EXPECTED %d zones ACTUAL %v %v", want+1, names, err)
			}
		})
	}
}
