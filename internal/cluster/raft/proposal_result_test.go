package raft

import (
	"encoding/json"
	"testing"
	"time"
)

// proposeAsDeposedLeader proposes a change on a leader without followers, runs
// overtake (what the next leader does to this node) and returns the result.
func proposeAsDeposedLeader(t *testing.T, overtake func(ci *ClusterIntegration)) error {
	t.Helper()
	ci := newFollowerCI(t, func() ([]byte, error) { return []byte("state"), nil })
	ci.node.mu.Lock()
	ci.node.state = StateLeader
	ci.node.mu.Unlock()
	res := make(chan error, 1)
	go func() {
		res <- ci.ProposeZoneChangeWait(ZoneCommand{Type: "add_record", Zone: "a.example.", Name: "mine", RData: []string{"192.0.2.1"}}, 10*time.Second)
	}()
	for dl := time.Now().Add(5 * time.Second); ci.node.lastIndexUnderLock() < 3; time.Sleep(time.Millisecond) {
		if time.Now().After(dl) {
			t.Fatal("change not proposed")
		}
	}
	overtake(ci)
	return <-res
}

// Another leader's entry at the index of a proposal means the proposal is
// lost; reaching that index used to count as its success (F959).
func TestProposalOverwrittenByNewLeaderFails(t *testing.T) {
	other, err := json.Marshal(ZoneCommand{Type: "add_record", Zone: "a.example.", Name: "theirs", RData: []string{"192.0.2.2"}})
	if err != nil {
		t.Fatal(err)
	}
	err = proposeAsDeposedLeader(t, func(ci *ClusterIntegration) {
		resp := ci.node.HandleAppendRequest(AppendRequest{
			Term: 2, LeaderID: "l", PrevLogIndex: 2, PrevLogTerm: 1, LeaderCommit: 3,
			Entries: []entry{{Index: 3, Term: 2, Type: EntryNormal, Command: other}},
		})
		if !resp.Success {
			t.Errorf("append refused: %+v", resp)
		}
	})
	if err == nil {
		t.Fatal("EXPECTED an error for a change that was discarded, ACTUAL success")
	}
}

// A snapshot that covers the proposal's index does not say what became of it.
func TestProposalCoveredBySnapshotIsNotASuccess(t *testing.T) {
	err := proposeAsDeposedLeader(t, func(ci *ClusterIntegration) {
		if r := ci.node.HandleSnapshotRequest(SnapshotRequest{Term: 2, LeaderID: "l", LastIndex: 9, LastTerm: 2, Data: []byte("leader")}); !r.Success {
			t.Errorf("install refused: %+v", r)
		}
	})
	if err == nil {
		t.Fatal("EXPECTED an error for an unknown outcome, ACTUAL success")
	}
}

// A change that is not committed in time fails and leaves no waiter behind.
func TestProposalTimeoutForgetsTheWaiter(t *testing.T) {
	ci := newFollowerCI(t, func() ([]byte, error) { return []byte("state"), nil })
	ci.node.mu.Lock()
	ci.node.state = StateLeader
	ci.node.mu.Unlock()
	if err := ci.ProposeZoneChangeWait(ZoneCommand{Type: "add_record", Zone: "a.example."}, 20*time.Millisecond); err == nil {
		t.Fatal("EXPECTED a timeout, ACTUAL success")
	}
	ci.node.mu.Lock()
	defer ci.node.mu.Unlock()
	if n := len(ci.proposals); n != 0 {
		t.Fatalf("EXPECTED no waiters, ACTUAL %d", n)
	}
}
