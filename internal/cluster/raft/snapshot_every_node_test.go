package raft

import (
	"testing"
	"time"

	"github.com/nothingdns/nothingdns/internal/util"
)

// newFollowerCI returns a started node that stays a follower holding two
// applied entries: its only peer is unreachable, and the election timeout is
// far away.
func newFollowerCI(t *testing.T, snapshot func() ([]byte, error)) *ClusterIntegration {
	t.Helper()
	ci, err := NewClusterIntegration("f", []NodeID{"l"}, map[NodeID]string{"l": "127.0.0.1:1"},
		"127.0.0.1:0", t.TempDir(), "", "", nil, util.DefaultLogger())
	if err != nil {
		t.Fatal(err)
	}
	ci.node.config.ElectionTimeout = time.Hour
	ci.SetSnapshotFns(snapshot, func([]byte) error { return nil })
	if err := ci.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ci.Stop() })
	resp := ci.node.HandleAppendRequest(AppendRequest{
		Term: 1, LeaderID: "l", LeaderCommit: 2,
		Entries: []entry{{Index: 1, Term: 1, Type: EntryNoOp}, {Index: 2, Term: 1, Type: EntryNoOp}},
	})
	if !resp.Success {
		t.Fatalf("append refused: %+v", resp)
	}
	for dl := time.Now().Add(5 * time.Second); ci.AppliedIndex() < 2; time.Sleep(time.Millisecond) {
		if time.Now().After(dl) {
			t.Fatal("entries not applied")
		}
	}
	return ci
}

// A follower bounds its own log; it used to keep every entry since it joined.
func TestFollowerSnapshotCompactsItsLog(t *testing.T) {
	ci := newFollowerCI(t, func() ([]byte, error) { return []byte("state"), nil })
	ci.takeSnapshot()
	wal, err := ci.wal.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	ci.node.mu.Lock()
	last, inMemory := ci.node.lastSnapshot, len(ci.node.log)
	ci.node.mu.Unlock()
	if last != 2 || inMemory != 0 || len(wal) != 0 {
		t.Fatalf("EXPECTED snapshot at 2 and an empty log, ACTUAL snapshot %d, %d entries in memory, %d in the WAL", last, inMemory, len(wal))
	}
	// The leader may still send entries the snapshot covers, then new ones.
	resp := ci.node.HandleAppendRequest(AppendRequest{
		Term: 1, LeaderID: "l", LeaderCommit: 3, PrevLogIndex: 1, PrevLogTerm: 1,
		Entries: []entry{{Index: 2, Term: 1, Type: EntryNoOp}, {Index: 3, Term: 1, Type: EntryNoOp}},
	})
	if !resp.Success || resp.MatchIndex != 3 || ci.node.lastIndexUnderLock() != 3 {
		t.Fatalf("append across the snapshot: %+v, last index %d", resp, ci.node.lastIndexUnderLock())
	}
}

// A leader snapshot installed while the follower reads its own state must win:
// what was read may be a mix of both.
func TestFollowerSnapshotYieldsToInstall(t *testing.T) {
	var ci *ClusterIntegration
	install := false
	ci = newFollowerCI(t, func() ([]byte, error) {
		if install {
			install = false
			if r := ci.node.HandleSnapshotRequest(SnapshotRequest{Term: 1, LeaderID: "l", LastIndex: 9, LastTerm: 1, Data: []byte("leader")}); !r.Success {
				t.Errorf("install refused: %+v", r)
			}
		}
		return []byte("torn"), nil
	})
	install = true
	ci.takeSnapshot()
	snap, err := ci.snapshotter.Load()
	if err != nil {
		t.Fatal(err)
	}
	ci.node.mu.Lock()
	held := string(ci.node.snapshotBytes)
	ci.node.mu.Unlock()
	if snap == nil || snap.LastIndex != 9 || string(snap.Data) != "leader" || held != "leader" {
		t.Fatalf("EXPECTED the leader's snapshot at 9, ACTUAL %+v, held %q", snap, held)
	}
	if _, err := ci.snapshotter.Load(); err != nil {
		t.Fatal(err)
	}
}
