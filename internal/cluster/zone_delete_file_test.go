package cluster

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/nothingdns/nothingdns/internal/cluster/raft"
	"github.com/nothingdns/nothingdns/internal/util"
	"github.com/nothingdns/nothingdns/internal/zone"
)

// A node whose disk refused to remove the zone file skipped the replicated
// deletion and served the zone for good, unlike the other nodes (F1018).
func TestApplyDeleteZone_FileCannotBeRemoved(t *testing.T) {
	dir := t.TempDir()
	m := zone.NewManager()
	m.SetZoneDir(dir)
	stuck := filepath.Join(dir, "stuck.example.zone") // os.Remove fails on a directory that is not empty
	if err := os.MkdirAll(filepath.Join(stuck, "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	m.LoadZone(zone.NewZone("ok.example."), "")
	m.LoadZone(zone.NewZone("stuck.example."), stuck)
	c := &Cluster{zoneManager: m, logger: util.NewLogger(util.ERROR, util.TextFormat, nil)}
	for _, name := range []string{"ok.example." /* control */, "stuck.example."} {
		err := c.applyRaftZoneCommand(raft.ZoneCommand{Type: "delete_zone", Zone: name})
		if _, served := m.Get(name); served || err != nil {
			t.Errorf("delete %s: EXPECTED gone, no error ACTUAL served=%v err=%v", name, served, err)
		}
	}
	if err := c.applyRaftZoneCommand(raft.ZoneCommand{Type: "delete_zone", Zone: "absent.example."}); err == nil {
		t.Error("deleting an unknown zone: EXPECTED an error")
	}
}
