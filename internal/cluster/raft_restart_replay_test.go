package cluster

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nothingdns/nothingdns/internal/util"
	"github.com/nothingdns/nothingdns/internal/zone"
)

// raftTestNode is one Raft-mode cluster member with a file-backed zone.
type raftTestNode struct {
	c *Cluster
	m *zone.Manager
}

func writeRaftTestZone(t *testing.T, path string) {
	t.Helper()
	const text = "$ORIGIN a.example.\n$TTL 300\n" +
		"@ IN SOA ns1.a.example. hostmaster.a.example. 1 3600 600 604800 300\n" +
		"@ IN NS ns1.a.example.\nns1 IN A 192.0.2.1\n"
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// startRaftTestNode starts a member the way the server does: the zone is read
// from its file, then the cluster joins on the same data directory.
func startRaftTestNode(t *testing.T, id, dir string, port int, peers []PeerConfig) *raftTestNode {
	t.Helper()
	// A peer entry naming the node itself is skipped: alone it makes a
	// single-member cluster.
	peers = append([]PeerConfig{{NodeID: id, Addr: fmt.Sprintf("127.0.0.1:%d", port)}}, peers...)
	m := zone.NewManager()
	path := filepath.Join(dir, "a.example.zone")
	if err := m.Load("a.example.", path); err != nil {
		t.Fatalf("load zone file: %v", err)
	}
	var c *Cluster
	var err error
	for try := 0; try < 50; try++ { // the port may still be taken for a moment
		c, err = New(Config{
			Enabled: true, AllowInsecureCluster: true, NodeID: id,
			BindAddr: "127.0.0.1", GossipPort: port, ConsensusMode: ConsensusRaft,
			DataDir: filepath.Join(dir, "raft"), Peers: peers, ZoneManager: m,
		}, util.NewLogger(util.ERROR, util.TextFormat, nil), nil)
		if err == nil || !errors.Is(err, syscall.EADDRINUSE) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := c.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	return &raftTestNode{c: c, m: m}
}

func raftWaitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for dl := time.Now().Add(15 * time.Second); time.Now().Before(dl); time.Sleep(5 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

// zoneState renders a.example. (records and serial) for comparison.
func (n *raftTestNode) zoneState() string {
	z, ok := n.m.Get("a.example.")
	if !ok {
		return "(no zone)"
	}
	z.RLock()
	defer z.RUnlock()
	var out []string
	for name, recs := range z.Records {
		for _, r := range recs {
			if r.Type != "SOA" {
				out = append(out, fmt.Sprintf("%s %s %s", name, r.Type, r.RData))
			}
		}
	}
	sort.Strings(out)
	return fmt.Sprintf("serial=%d %s", z.SOA.Serial, strings.Join(out, "; "))
}

func (n *raftTestNode) applied() int64 { return n.c.raft.Stats().AppliedIndex }

// replaceWWW replaces www's address through a zone batch guarded by a
// fingerprint, as a dynamic update does.
func (n *raftTestNode) replaceWWW(t *testing.T, old, new string) {
	t.Helper()
	fp, err := n.c.ZoneFingerprint("a.example.", []string{"www"})
	if err != nil {
		t.Fatal(err)
	}
	if err := n.c.ProposeZoneBatch("a.example.", []ZoneOp{
		{Op: ZoneOpDeleteRData, Name: "www", Type: "A", RData: old},
		{Op: ZoneOpAdd, Name: "www", Type: "A", TTL: 60, RData: new},
	}, ZoneBatchPrecondition{Names: []string{"www"}, Fingerprint: fp}); err != nil {
		t.Fatalf("batch: %v", err)
	}
}

// copyRaftTestDir copies a node's files while it runs, as they would be found
// after a crash (a clean stop saves a snapshot first).
func copyRaftTestDir(t *testing.T, from string) string {
	t.Helper()
	to := t.TempDir()
	if err := os.CopyFS(to, os.DirFS(from)); err != nil {
		t.Fatal(err)
	}
	return to
}

// A restarted member must hold the zone it held before the restart: the log
// entries it replays are already part of the zone it read from its file (F954).
func TestRaftRestartKeepsZoneState(t *testing.T) {
	add := func(t *testing.T, n *raftTestNode, name, ip string) {
		t.Helper()
		if err := n.c.ProposeAddRecord("a.example.", name, "A", "IN", 60, ip); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, n *raftTestNode)
	}{
		{"control: single add", func(t *testing.T, n *raftTestNode) { add(t, n, "www", "192.0.2.10") }},
		{"add then dynamic update", func(t *testing.T, n *raftTestNode) {
			add(t, n, "www", "192.0.2.10")
			n.replaceWWW(t, "192.0.2.10", "192.0.2.20")
		}},
		{"add then delete", func(t *testing.T, n *raftTestNode) {
			add(t, n, "tmp", "192.0.2.30")
			if err := n.c.ProposeDeleteRecordData("a.example.", "tmp", "A", "192.0.2.30"); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		for _, crash := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/crash=%v", tc.name, crash), func(t *testing.T) {
				t.Parallel()
				dir := t.TempDir()
				writeRaftTestZone(t, filepath.Join(dir, "a.example.zone"))
				n := startRaftTestNode(t, "n1", dir, 0, nil)
				raftWaitFor(t, "leader", n.c.IsLeader)
				tc.change(t, n)
				want, applied := n.zoneState(), n.applied()
				if crash {
					dir = copyRaftTestDir(t, dir)
				}
				if err := n.c.Stop(); err != nil {
					t.Fatal(err)
				}

				n = startRaftTestNode(t, "n1", dir, 0, nil)
				defer n.c.Stop()
				// The new term's no-op entry is applied after every replayed one.
				raftWaitFor(t, "log replay", func() bool { return n.applied() > applied })
				if got := n.zoneState(); got != want {
					t.Errorf("zone after restart differs\nEXPECTED: %s\nACTUAL:   %s", want, got)
				}
			})
		}
	}
}

// A zone that no file or database holds exists only in the Raft data.
func TestRaftRestartRebuildsZoneWithoutFile(t *testing.T) {
	for _, crash := range []bool{false, true} {
		t.Run(fmt.Sprintf("crash=%v", crash), func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			start := func(dir string) *raftTestNode {
				m := zone.NewManager()
				c, err := New(Config{
					Enabled: true, AllowInsecureCluster: true, NodeID: "n1", BindAddr: "127.0.0.1",
					ConsensusMode: ConsensusRaft, DataDir: dir, ZoneManager: m,
					Peers: []PeerConfig{{NodeID: "n1", Addr: "127.0.0.1:0"}},
				}, util.NewLogger(util.ERROR, util.TextFormat, nil), nil)
				if err != nil {
					t.Fatal(err)
				}
				if err := c.Start(); err != nil {
					t.Fatal(err)
				}
				return &raftTestNode{c: c, m: m}
			}
			n := start(dir)
			raftWaitFor(t, "leader", n.c.IsLeader)
			if err := n.c.ProposeCreateZone("a.example.", 300, "hostmaster.a.example.", []string{"ns1.a.example."}); err != nil {
				t.Fatal(err)
			}
			if err := n.c.ProposeAddRecord("a.example.", "www", "A", "IN", 60, "192.0.2.10"); err != nil {
				t.Fatal(err)
			}
			want, applied := n.zoneState(), n.applied()
			if crash {
				dir = copyRaftTestDir(t, dir)
			}
			if err := n.c.Stop(); err != nil {
				t.Fatal(err)
			}
			n = start(dir)
			defer n.c.Stop()
			raftWaitFor(t, "log replay", func() bool { return n.applied() > applied })
			if got := n.zoneState(); got != want {
				t.Errorf("EXPECTED: %s\nACTUAL:   %s", want, got)
			}
		})
	}
}

// raftTestCluster is three members that reach each other over loopback.
type raftTestCluster struct {
	nodes map[string]*raftTestNode
	dirs  map[string]string
	peers map[string][]PeerConfig
	ports map[string]int
}

func startRaftTestCluster(t *testing.T) *raftTestCluster {
	t.Helper()
	ids := []string{"n1", "n2", "n3"}
	tc := &raftTestCluster{nodes: map[string]*raftTestNode{}, dirs: map[string]string{}, peers: map[string][]PeerConfig{}, ports: map[string]int{}}
	// Hold the ports together so that they differ; another process can still
	// take one before the node binds it, which startRaftTestNode retries.
	var lns []net.Listener
	addrs := map[string]string{}
	for _, id := range ids {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		lns = append(lns, ln)
		addrs[id], tc.ports[id] = ln.Addr().String(), ln.Addr().(*net.TCPAddr).Port
	}
	for _, ln := range lns {
		ln.Close()
	}
	for _, id := range ids {
		for _, p := range ids {
			if p != id {
				tc.peers[id] = append(tc.peers[id], PeerConfig{NodeID: p, Addr: addrs[p]})
			}
		}
		tc.dirs[id] = t.TempDir()
		writeRaftTestZone(t, filepath.Join(tc.dirs[id], "a.example.zone"))
		tc.start(t, id)
	}
	t.Cleanup(func() {
		for _, n := range tc.nodes {
			_ = n.c.Stop()
		}
	})
	return tc
}

func (tc *raftTestCluster) start(t *testing.T, id string) {
	t.Helper()
	tc.nodes[id] = startRaftTestNode(t, id, tc.dirs[id], tc.ports[id], tc.peers[id])
}

func (tc *raftTestCluster) stop(t *testing.T, id string) {
	t.Helper()
	if err := tc.nodes[id].c.Stop(); err != nil {
		t.Fatal(err)
	}
}

func (tc *raftTestCluster) leader(t *testing.T) (id string, followers []string) {
	t.Helper()
	raftWaitFor(t, "leader known to all", func() bool {
		id, followers = "", nil
		for name, n := range tc.nodes {
			if n.c.IsLeader() {
				id = name
			} else {
				followers = append(followers, name)
			}
		}
		for _, n := range tc.nodes {
			if n.c.RaftLeaderID() != id {
				return false
			}
		}
		return id != ""
	})
	return id, followers
}

// A follower that restarts must match the leader again.
func TestRaftFollowerRestartMatchesLeader(t *testing.T) {
	t.Parallel()
	for _, crash := range []bool{false, true} {
		t.Run(fmt.Sprintf("crash=%v", crash), func(t *testing.T) {
			t.Parallel()
			tc := startRaftTestCluster(t)
			leader, followers := tc.leader(t)
			l, f := tc.nodes[leader], followers[0]
			if err := l.c.ProposeAddRecord("a.example.", "www", "A", "IN", 60, "192.0.2.10"); err != nil {
				t.Fatal(err)
			}
			l.replaceWWW(t, "192.0.2.10", "192.0.2.20")
			raftWaitFor(t, "follower caught up", func() bool { return tc.nodes[f].zoneState() == l.zoneState() })
			if crash {
				// The zone changes in memory first; copy only once the file has it.
				raftWaitFor(t, "follower's zone file", func() bool {
					b, err := os.ReadFile(filepath.Join(tc.dirs[f], "a.example.zone"))
					return err == nil && strings.Contains(string(b), "192.0.2.20")
				})
				dir := copyRaftTestDir(t, tc.dirs[f])
				tc.stop(t, f)
				tc.dirs[f] = dir
			} else {
				tc.stop(t, f)
			}
			tc.start(t, f)
			if err := l.c.ProposeAddRecord("a.example.", "last", "A", "IN", 60, "192.0.2.40"); err != nil {
				t.Fatal(err)
			}
			raftWaitFor(t, "follower replay", func() bool { return tc.nodes[f].applied() >= l.applied() })
			if want, got := l.zoneState(), tc.nodes[f].zoneState(); got != want {
				t.Errorf("follower after restart\nEXPECTED: %s\nACTUAL:   %s", want, got)
			}
		})
	}
}

// The documented way to bring a node that diverged under an earlier release
// back in line: stop it, remove its Raft log, start it.
func TestRaftFollowerWithoutLogTakesLeaderState(t *testing.T) {
	t.Parallel()
	tc := startRaftTestCluster(t)
	leader, followers := tc.leader(t)
	l, f := tc.nodes[leader], followers[0]
	if err := l.c.ProposeAddRecord("a.example.", "www", "A", "IN", 60, "192.0.2.10"); err != nil {
		t.Fatal(err)
	}
	raftWaitFor(t, "followers caught up", func() bool {
		return tc.nodes[f].zoneState() == l.zoneState() && tc.nodes[followers[1]].zoneState() == l.zoneState()
	})
	// Stopping saves a snapshot, which the running members otherwise do twice
	// a minute; the new leader then has no log from the start to send.
	want := l.zoneState()
	for id := range tc.nodes {
		tc.stop(t, id)
	}
	for _, d := range []string{"raft-wal", "snapshots"} {
		if err := os.RemoveAll(filepath.Join(tc.dirs[f], "raft", d)); err != nil {
			t.Fatal(err)
		}
	}
	// Its zone diverged: a stale record and a serial ahead of the leader's.
	const diverged = "$ORIGIN a.example.\n$TTL 300\n" +
		"@ IN SOA ns1.a.example. hostmaster.a.example. 50 3600 600 604800 300\n" +
		"@ IN NS ns1.a.example.\nns1 IN A 192.0.2.1\nstale IN A 192.0.2.66\n"
	path := filepath.Join(tc.dirs[f], "a.example.zone")
	if err := os.WriteFile(path, []byte(diverged), 0o600); err != nil {
		t.Fatal(err)
	}
	for id := range tc.nodes {
		tc.start(t, id)
	}
	raftWaitFor(t, "leader state installed", func() bool { return tc.nodes[f].zoneState() == want })
	raftWaitFor(t, "zone file rewritten", func() bool {
		b, err := os.ReadFile(path)
		return err == nil && !strings.Contains(string(b), "stale") && strings.Contains(string(b), "192.0.2.10")
	})
}

// A zone replaced from a Raft snapshot stays tied to its zone file, so later
// changes keep reaching the file that a restart or a config reload reads.
func TestRaftSnapshotRestoreKeepsZoneFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.example.zone")
	writeRaftTestZone(t, path)
	m := zone.NewManager()
	if err := m.Load("a.example.", path); err != nil {
		t.Fatal(err)
	}
	c := &Cluster{zoneManager: m, logger: util.NewLogger(util.ERROR, util.TextFormat, nil)}
	fileHas := func(s string) bool {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Contains(string(b), s)
	}
	add := func(name, ip string) {
		if err := m.AddRecord("a.example.", zone.Record{Name: name, Type: "A", TTL: 60, RData: ip}); err != nil {
			t.Fatal(err)
		}
	}
	add("before", "192.0.2.10")
	if !fileHas("192.0.2.10") {
		t.Fatal("control: a change before the restore did not reach the zone file")
	}
	snap, err := c.snapshotZones()
	if err != nil {
		t.Fatal(err)
	}
	// This node missed the change the snapshot holds.
	if err := m.DeleteRecordData("a.example.", "before", "A", "192.0.2.10"); err != nil {
		t.Fatal(err)
	}
	if err := c.restoreZones(snap); err != nil {
		t.Fatal(err)
	}
	if !fileHas("192.0.2.10") {
		t.Error("the zone file lost a change of the restored state")
	}
	if got := m.ZoneFile("a.example."); got != path {
		t.Errorf("zone file after restore: EXPECTED %q ACTUAL %q", path, got)
	}
	add("after", "192.0.2.11")
	if !fileHas("192.0.2.11") {
		t.Errorf("a change after the restore did not reach the zone file")
	}
}

// At start a zone file that the cluster's state does not know (an operator put
// it into zone_dir while the node was down) must not be deleted from disk, and
// a file edited meanwhile must not be overwritten.
func TestRaftBootRestoreLeavesOperatorFiles(t *testing.T) {
	dir := t.TempDir()
	writeRaftTestZone(t, filepath.Join(dir, "a.example.zone"))
	n := startRaftTestNode(t, "n1", dir, 0, nil)
	raftWaitFor(t, "leader", n.c.IsLeader)
	if err := n.c.ProposeAddRecord("a.example.", "www", "A", "IN", 60, "192.0.2.10"); err != nil {
		t.Fatal(err)
	}
	snap, err := n.c.snapshotZones()
	if err != nil {
		t.Fatal(err)
	}
	if err := n.c.Stop(); err != nil {
		t.Fatal(err)
	}

	const edited = "$ORIGIN a.example.\n$TTL 300\n" +
		"@ IN SOA ns1.a.example. hostmaster.a.example. 99 3600 600 604800 300\n" +
		"@ IN NS ns1.a.example.\nns1 IN A 192.0.2.99 ; edited\n"
	const added = "$ORIGIN b.example.\n$TTL 300\n" +
		"@ IN SOA ns1.b.example. hostmaster.b.example. 1 3600 600 604800 300\n" +
		"@ IN NS ns1.b.example.\nns1 IN A 192.0.2.2\n"
	aPath, bPath := filepath.Join(dir, "a.example.zone"), filepath.Join(dir, "b.example.zone")
	for path, text := range map[string]string{aPath: edited, bPath: added} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	m := zone.NewManager()
	m.SetZoneDir(dir)
	for name, path := range map[string]string{"a.example.": aPath, "b.example.": bPath} {
		if err := m.Load(name, path); err != nil {
			t.Fatal(err)
		}
	}
	c := &Cluster{zoneManager: m, logger: util.NewLogger(util.ERROR, util.TextFormat, nil)}
	c.raftBooting.Store(true)
	if err := c.restoreZones(snap); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Get("b.example."); ok {
		t.Error("control: a zone outside the cluster's state is still served")
	}
	if b, err := os.ReadFile(bPath); err != nil || string(b) != added {
		t.Errorf("new zone file: EXPECTED kept ACTUAL %q, %v", b, err)
	}
	if b, err := os.ReadFile(aPath); err != nil || string(b) != edited {
		t.Errorf("edited zone file: EXPECTED kept ACTUAL %q, %v", b, err)
	}
}

// Members that stopped answering must not be reported alive (F956).
func TestRaftDeadPeersAreNotReportedAlive(t *testing.T) {
	t.Parallel()
	tc := startRaftTestCluster(t)
	expect := func(who string, alive int, healthy bool) {
		t.Helper()
		var s Stats
		// Look a fixed number of times, not until a deadline: on a stalled
		// machine a deadline can pass with hardly any looks.
		for look := 0; look < 1000; look++ {
			if s = tc.nodes[who].c.Stats(); s.AliveCount == alive && s.IsHealthy == healthy {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Errorf("%s: EXPECTED alive=%d healthy=%v ACTUAL alive=%d healthy=%v", who, alive, healthy, s.AliveCount, s.IsHealthy)
	}
	leader, followers := tc.leader(t)
	for id := range tc.nodes {
		expect(id, 3, true)
	}
	// An idle cluster stays that way.
	for dl := time.Now().Add(2 * time.Second); time.Now().Before(dl); time.Sleep(20 * time.Millisecond) {
		for id, n := range tc.nodes {
			if s := n.c.Stats(); s.AliveCount != 3 {
				t.Fatalf("control: idle healthy cluster: %s reports alive=%d", id, s.AliveCount)
			}
		}
	}
	tc.stop(t, followers[0])
	expect(leader, 2, true)
	tc.stop(t, leader)
	expect(followers[1], 1, false)
}
