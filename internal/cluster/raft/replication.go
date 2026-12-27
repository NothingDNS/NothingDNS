package raft

import (
	"context"
	"fmt"

	"github.com/nothingdns/nothingdns/internal/util"
)

// Propose proposes a command for replication. If node is not leader, returns error.
func (n *Node) Propose(command []byte, entryType EntryType) error {
	_, err := n.ProposeEntry(command, entryType)
	return err
}

// ProposeEntry is Propose that also returns the global index assigned to the
// new entry, so callers can wait for it to be applied. Returns an error if
// this node is not the leader.
func (n *Node) ProposeEntry(command []byte, entryType EntryType) (Index, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.proposeEntryLocked(command, entryType)
}

// proposeEntryLocked is ProposeEntry for a caller that holds n.mu.
func (n *Node) proposeEntryLocked(command []byte, entryType EntryType) (Index, error) {
	if n.state != StateLeader {
		return 0, fmt.Errorf("not leader (state=%s)", n.state)
	}
	// F168: an entry that cannot fit in a single AppendEntries frame can
	// never be replicated — every request for a follower at that index
	// (heartbeats included) would be refused by writeFramed. Refuse it here
	// before it is persisted rather than wedge replication.
	if limit := appendEntriesBudget(n.config.NodeID) - appendEntryWireOverhead; len(command) > limit {
		return 0, fmt.Errorf("command too large for replication (%d > %d bytes)", len(command), limit)
	}

	e := entry{
		Index: n.lastIndex() + 1,
		Term:  n.currentTerm,
		Type:  entryType,
	}
	if command != nil {
		cmd := make([]byte, len(command))
		copy(cmd, command)
		e.Command = cmd
	}

	n.log = append(n.log, e)
	// Durably record the entry before it can be replicated/committed. If the
	// WAL write/fsync fails, roll back the in-memory append so the log matches
	// durable state and refuse the proposal — never replicate or commit an
	// entry the leader itself could not persist.
	if err := n.persistEntriesLocked(n.log[len(n.log)-1:]); err != nil {
		n.log = n.log[:len(n.log)-1]
		return 0, fmt.Errorf("persist proposed entry: %w", err)
	}

	// Try to advance commit immediately: when the leader's own copy is
	// already a quorum (single-node cluster), the entry commits here with no
	// peer round-trip. For multi-node clusters this is a no-op until acks
	// arrive (peers' matchIndex is still behind).
	n.maybeAdvanceCommitIndex()

	// Send to followers asynchronously
	go n.replicateToFollowers(e)

	return e.Index, nil
}

// replicateToFollowers pushes newly-appended entries to every follower
// immediately after a Propose, instead of waiting for the next heartbeat
// tick. Each peer is served from its own nextIndex via replicateTo, so a
// lagging follower still receives exactly the entries it's missing.
// snapshotPeerIDs returns a copy of the current peer IDs under n.mu.
// Broadcast functions use this to iterate without racing membership
// changes (which replace n.peers under the same lock). Without the
// snapshot, iterating n.peers outside the lock races with
// membership.go's `n.peers = n.jointConfig.NewPeers`, triggering Go's
// "fatal error: concurrent map iteration and map write."
func (n *Node) snapshotPeerIDs() []NodeID {
	n.mu.Lock()
	defer n.mu.Unlock()
	ids := make([]NodeID, 0, len(n.peers))
	for id := range n.peers {
		ids = append(ids, id)
	}
	return ids
}

func (n *Node) replicateToFollowers(_ entry) {
	n.mu.Lock()
	term := n.currentTerm
	isLeader := n.state == StateLeader
	n.mu.Unlock()
	if !isLeader {
		return
	}

	for _, peerID := range n.snapshotPeerIDs() {
		go func(peerID NodeID) {
			defer func() {
				if r := recover(); r != nil {
					util.Errorf("raft: panic in replicateToFollowers for peer %s: %v", peerID, r)
				}
			}()
			n.replicateTo(peerID, term)
		}(peerID)
	}
}

// broadcastVoteRequest sends vote requests to all peers.
func (n *Node) broadcastVoteRequest(term Term, lastLogIndex Index, lastLogTerm Term) {
	for _, peerID := range n.snapshotPeerIDs() {
		go func(peerID NodeID) {
			defer func() {
				if r := recover(); r != nil {
					util.Errorf("raft: panic in broadcastVoteRequest for peer %s: %v", peerID, r)
				}
			}()
			req := VoteRequest{
				Term:         term,
				CandidateID:  n.config.NodeID,
				LastLogIndex: lastLogIndex,
				LastLogTerm:  lastLogTerm,
			}
			// RPC call — would be injected in real implementation
			n.sendVoteRequest(peerID, req)
		}(peerID)
	}
}

// broadcastHeartbeat sends AppendEntries to every peer. A "heartbeat" in
// this implementation is just a normal AppendEntries built from the peer's
// nextIndex: if the follower is behind it carries the missing entries, if
// it's caught up it carries none. This is the standard Raft model and is
// what lets the leader's periodic tick double as the catch-up driver.
func (n *Node) broadcastHeartbeat(term Term) {
	for _, peerID := range n.snapshotPeerIDs() {
		go func(peerID NodeID) {
			defer func() {
				if r := recover(); r != nil {
					util.Errorf("raft: panic in broadcastHeartbeat for peer %s: %v", peerID, r)
				}
			}()
			n.replicateTo(peerID, term)
		}(peerID)
	}
}

// buildAppendRequestLocked assembles the AppendEntries to send to peerID
// from its current nextIndex. ok is false only when the entries the peer
// needs have already been compacted into a snapshot (the caller should
// send an InstallSnapshot instead — not yet wired). MUST hold n.mu.
func (n *Node) buildAppendRequestLocked(peerID NodeID, term Term) (AppendRequest, bool) {
	nextIdx := n.nextIndex[peerID]
	if nextIdx < 1 {
		nextIdx = 1
	}
	prevLogIndex := nextIdx - 1
	if prevLogIndex < n.lastSnapshot {
		// The follower is so far behind that PrevLog is inside our
		// snapshot; a plain AppendEntries can't bridge that gap.
		return AppendRequest{}, false
	}
	prevLogTerm, ok := n.entryTerm(prevLogIndex)
	if !ok {
		return AppendRequest{}, false
	}
	return AppendRequest{
		Term:          term,
		LeaderID:      n.config.NodeID,
		PrevLogIndex:  prevLogIndex,
		PrevLogTerm:   prevLogTerm,
		Entries:       n.limitAppendBatchLocked(n.entriesFrom(nextIdx)),
		LeaderCommit:  n.commitIndex,
		LeaderDNSAddr: n.dnsAddr,
	}, true
}

// appendEntryWireOverhead is the per-entry framing cost in encodeEntrySlice
// (index, term, type, command length, commitment).
const appendEntryWireOverhead = 8 + 8 + 1 + 4 + 8

// appendFrameSlack reserves room for the AEAD nonce and tag (28 bytes for
// AES-GCM) that writeFramed adds on encrypted clusters.
const appendFrameSlack = 64

// appendEntriesBudget is the number of bytes the encoded entries of one
// AppendEntries may occupy so the whole request still fits in a frame.
func appendEntriesBudget(leaderID NodeID) int {
	// encodeAppendRequest fixed fields + the entry-slice count prefix.
	fixed := 8 + 4 + len(leaderID) + 8 + 8 + 4 + 8 + 4
	return maxRPCMessageBytes - appendFrameSlack - fixed
}

// limitAppendBatchLocked trims a replication batch to Config.MaxLogEntries
// entries and to the frame byte budget (F167). Without it a follower lagging
// by more than one frame's worth of commands gets a request writeFramed
// always refuses and never catches up. The first entry is always kept
// (ProposeEntry guarantees it fits). MUST hold n.mu.
func (n *Node) limitAppendBatchLocked(entries []entry) []entry {
	budget := appendEntriesBudget(n.config.NodeID) - (2 + len(n.dnsAddr)) // F562 trailer
	used := 0
	for i, e := range entries {
		if n.config.MaxLogEntries > 0 && i >= n.config.MaxLogEntries {
			return entries[:i]
		}
		used += appendEntryWireOverhead + len(e.Command)
		if i > 0 && used > budget {
			return entries[:i]
		}
	}
	return entries
}

// replicateTo sends one AppendEntries to a single peer based on its nextIndex,
// or an InstallSnapshot when the peer has fallen behind our snapshot. Used by
// the heartbeat tick and immediately after a Propose.
func (n *Node) replicateTo(peerID NodeID, term Term) {
	n.mu.Lock()
	if n.state != StateLeader || n.currentTerm != term {
		n.mu.Unlock()
		return
	}
	req, ok := n.buildAppendRequestLocked(peerID, term)
	if !ok {
		// The follower needs entries we've already compacted into our
		// snapshot — bridge the gap with InstallSnapshot.
		snap := SnapshotRequest{
			Term:      term,
			LeaderID:  n.config.NodeID,
			Data:      n.snapshotBytes,
			LastIndex: n.lastSnapshot,
			LastTerm:  n.lastSnapshotTerm,
		}
		hasSnap := n.lastSnapshot > 0 && len(n.snapshotBytes) > 0
		n.mu.Unlock()
		if hasSnap {
			n.sendInstallSnapshot(peerID, snap)
		}
		return
	}
	n.mu.Unlock()
	n.sendAppendRequest(peerID, req)
}

// installLeaderSnapshot records a snapshot this node just took (on any role;
// a follower may lead later): it caches the payload for InstallSnapshot sends,
// advances lastSnapshot/lastSnapshotTerm, and compacts the in-memory log and
// the WAL up to index. The caller has already saved the snapshot to disk.
func (n *Node) installLeaderSnapshot(index Index, term Term, data []byte) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if index <= n.lastSnapshot || index > n.lastIndex() {
		return
	}
	remove := int(index - n.lastSnapshot) // entries lastSnapshot+1 .. index
	if remove >= len(n.log) {
		n.log = n.log[:0]
	} else {
		n.log = append([]entry(nil), n.log[remove:]...)
	}
	n.lastSnapshot = index
	n.lastSnapshotTerm = term
	n.snapshotBytes = data
	// Bound the WAL: entries up to the snapshot are now redundant.
	if n.persister != nil {
		if err := n.persister.CompactBefore(index); err != nil {
			util.Errorf("raft: WAL compaction to %d failed: %v", index, err)
		}
	}
}

// sendInstallSnapshot streams a snapshot to a peer and advances its
// progress only after the follower ACKNOWLEDGES the install. A transport
// success alone is not enough: the follower may refuse the install
// (stale term, Restore failure), and advancing matchIndex on an
// uninstalled snapshot would let the leader count it toward quorum.
func (n *Node) sendInstallSnapshot(peerID NodeID, req SnapshotRequest) {
	if n.transport == nil {
		return
	}
	// In-flight guard: at most one outstanding snapshot send per peer.
	// The ACK can take longer than a heartbeat interval, and every
	// heartbeat that finds the peer still behind lastSnapshot would
	// otherwise launch another full send — a resend storm that hammers
	// the follower with repeated Restore+CompactBefore under its lock.
	n.mu.Lock()
	if n.snapshotInFlight[peerID] {
		n.mu.Unlock()
		return
	}
	n.snapshotInFlight[peerID] = true
	n.mu.Unlock()

	go func() {
		defer func() {
			if r := recover(); r != nil {
				util.Errorf("raft: panic in sendInstallSnapshot: %v", r)
			}
			n.mu.Lock()
			delete(n.snapshotInFlight, peerID)
			n.mu.Unlock()
		}()
		resp, ok := n.sendSnapshotChunks(peerID, req)
		if !ok {
			return
		}
		n.mu.Lock()
		defer n.mu.Unlock()
		if resp.Term > n.currentTerm {
			// Follower is in a newer term: step down.
			if err := n.advanceTermLocked(resp.Term); err != nil {
				util.Errorf("raft: snapshot response term advance failed: %v", err)
			}
			n.state = StateFollower
			return
		}
		if !resp.Success {
			return
		}
		if n.state == StateLeader && n.currentTerm == req.Term {
			if req.LastIndex > n.matchIndex[peerID] {
				n.matchIndex[peerID] = req.LastIndex
			}
			if n.nextIndex[peerID] < req.LastIndex+1 {
				n.nextIndex[peerID] = req.LastIndex + 1
			}
		}
	}()
}

// snapshotChunkBytes is the largest slice of snapshot data carried by one
// InstallSnapshot RPC. A whole-snapshot frame is refused by writeFramed once
// the state machine outgrows maxRPCMessageBytes, which would leave a follower
// that needs a snapshot permanently behind (F173); larger snapshots are sent
// as a sequence of chunks of this size.
const snapshotChunkBytes = maxRPCMessageBytes / 4

// sendSnapshotChunks delivers req to peerID, splitting Data into
// snapshotChunkBytes chunks when it does not fit one. It returns the
// response to the final (installing) chunk. ok is false when a send failed,
// a chunk was refused, or this node stopped leading req.Term mid-transfer;
// a newer term seen in an intermediate response is handled here.
func (n *Node) sendSnapshotChunks(peerID NodeID, req SnapshotRequest) (*SnapshotResponse, bool) {
	data := req.Data
	off := 0
	for {
		chunk := req
		if len(data) > snapshotChunkBytes {
			end := off + snapshotChunkBytes
			if end > len(data) {
				end = len(data)
			}
			chunk.Data = data[off:end]
			chunk.Offset = uint64(off)
			chunk.Total = uint64(len(data))
			off = end
		} else {
			off = len(data)
		}
		ctx, cancel := context.WithTimeout(context.Background(), raftRPCTimeout)
		resp, err := n.transport.SendSnapshot(ctx, peerID, chunk)
		cancel()
		if err != nil || resp == nil {
			return nil, false
		}
		n.noteContact(peerID)
		if off >= len(data) {
			return resp, true
		}
		n.mu.Lock()
		if resp.Term > n.currentTerm {
			if err := n.advanceTermLocked(resp.Term); err != nil {
				util.Errorf("raft: snapshot response term advance failed: %v", err)
			}
			n.state = StateFollower
			n.mu.Unlock()
			return nil, false
		}
		stillLeader := n.state == StateLeader && n.currentTerm == req.Term
		n.mu.Unlock()
		if !resp.Success || !stillLeader {
			return nil, false
		}
	}
}
