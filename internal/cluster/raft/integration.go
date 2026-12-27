package raft

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nothingdns/nothingdns/internal/util"
)

// ClusterIntegration integrates Raft consensus into the cluster.
type ClusterIntegration struct {
	node         *Node
	stateMachine *ZoneStateMachine
	transport    *TCPTransport
	rpcServer    *RPCServer
	wal          *WAL
	snapshotter  *Snapshotter
	logger       *util.Logger // structured logger; no raw log.Printf

	// Configuration
	config Config
	nodeID NodeID
	peers  []NodeID

	mu sync.RWMutex

	// Applied index tracking
	appliedIndex    Index
	lastAppliedTerm Term
	// snapshotGen counts snapshot installs (bumped by fastForwardApplied).
	// The apply loop compares it across each entry's apply to detect an
	// InstallSnapshot that superseded its in-flight batch (F174). Guarded
	// by node.mu.
	snapshotGen uint64

	// booted is set once bootstrapState succeeded: only then do the zones
	// match appliedIndex, so only then may Stop save them.
	booted atomic.Bool

	// applyHook, when set, is invoked with each committed ZoneCommand so the
	// real zone store can be updated. Guarded by mu.
	applyHook func(ZoneCommand) error

	// proposals holds the local callers waiting for the entry at an index to
	// be applied. Guarded by node.mu.
	proposals map[Index]*pendingProposal

	// snapshotFn produces the full state-machine snapshot payload (the real
	// zone store, serialized). Used by the leader to take/send snapshots.
	// restoreFn loads a snapshot payload into the real store; used at boot to
	// restore the latest persisted snapshot. Guarded by mu.
	snapshotFn func() ([]byte, error)
	restoreFn  func([]byte) error

	// applyMu serializes state-machine application with snapshot capture, so a
	// snapshot reads a consistent (appliedIndex, zone-store) pair.
	applyMu sync.Mutex

	stopCh   chan struct{}
	stopOnce sync.Once // guards Stop() against second-call panic
	wg       sync.WaitGroup
}

// pendingProposal is a caller waiting for the outcome of its entry. term tells
// its entry from one that another leader put at the same index.
type pendingProposal struct {
	term   Term
	result chan error // buffered: the outcome is delivered once
}

// ApplyError reports that a proposed change was replicated and then refused by
// this node's zone store. The other nodes apply the same command to the same
// zones and refuse it too, unless the cause is local (a file that cannot be
// removed).
type ApplyError struct{ Err error }

func (e *ApplyError) Error() string { return e.Err.Error() }
func (e *ApplyError) Unwrap() error { return e.Err }

// errProposalLost and errProposalOutcomeUnknown end the wait for a proposal
// made by a leader that has been replaced since.
var (
	errProposalLost           = errors.New("raft: leadership changed and the change was discarded; retry it")
	errProposalOutcomeUnknown = errors.New("raft: leadership changed; whether the change was applied is unknown")
)

// NewClusterIntegration creates a new Raft cluster integration.
// encryptionKey is a hex-encoded 32-byte AES-256 key used for the
// network/transport AEAD. If empty, transport AEAD is disabled
// (dev-only; production must supply a key).
//
// snapshotEncryptionKey, when set, is an independent hex-encoded
// 32-byte AES-256 key used for on-disk snapshot encryption (L-6).
// Empty leaves snapshots in plaintext (existing behaviour).
// peerAddrs maps each peer NodeID to its reachable RPC address. When an entry
// is missing (or the whole map is nil), the NodeID itself is used as the
// address — preserving the old behavior for callers/tests that name peers by
// their address.
//
// rpcTLS, when non-nil, wraps the Raft RPC listener and peer dials in TLS
// (typically mTLS built from cluster.rpc.*). It is independent of the
// message-level AEAD derived from encryptionKey: AEAD authenticates every
// frame, while TLS adds transport-level mutual authentication. nil = plain TCP.
func NewClusterIntegration(nodeID NodeID, peers []NodeID, peerAddrs map[NodeID]string, addr string, dataDir string, encryptionKey, snapshotEncryptionKey string, rpcTLS *tls.Config, logger *util.Logger) (*ClusterIntegration, error) {
	config := DefaultConfig()
	config.NodeID = nodeID
	// Wire the on-disk data directory so HardState (currentTerm/votedFor) is
	// persisted and reloaded across restarts. Without this, persistHardStateLocked
	// silently no-ops and NewNode skips loadHardState, so a restarted node comes
	// back at term 0 with no vote record and can grant the same term's vote twice
	// → split-brain (election-safety violation). The WAL and snapshotter use
	// dataDir/raft-wal and dataDir/snapshots; HardState lives at
	// dataDir/raft-hardstate.bin, so there is no path collision.
	config.DataDir = dataDir

	// Derive AEAD from the cluster encryption key (same scheme as gossip).
	var aead cipher.AEAD
	if encryptionKey != "" {
		key, err := hex.DecodeString(encryptionKey)
		if err != nil {
			return nil, fmt.Errorf("invalid encryption key hex: %w", err)
		}
		if len(key) != 32 {
			return nil, fmt.Errorf("encryption key must be 32 bytes (%d provided)", len(key))
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, fmt.Errorf("aes cipher: %w", err)
		}
		aead, err = cipher.NewGCM(block)
		if err != nil {
			return nil, fmt.Errorf("gcm: %w", err)
		}
		// Warn if running without transport-level encryption.
		// Note: the gossip protocol uses AES-256-GCM with per-sender sequence tracking.
	}

	// Create transport with optional TLS + AEAD encryption (nil AEAD = plaintext
	// for dev). rpcTLS, when set, also wraps peer dials in (m)TLS.
	transport := NewTCPTransport(rpcTLS, aead)

	// Register each peer's reachable RPC address.
	for _, peerID := range peers {
		paddr := peerAddrs[peerID]
		if paddr == "" {
			paddr = string(peerID) // fall back to NodeID-as-address
		}
		transport.SetPeerAddr(peerID, paddr)
	}

	// Create Raft node.
	node, err := NewNode(config, peers, transport)
	if err != nil {
		return nil, fmt.Errorf("raft node: %w", err)
	}

	// ONE shared state machine. The node uses it for snapshot install
	// (Restore), and the apply loop below uses the same instance to apply
	// committed entries and to serve reads. The previous code created two
	// independent ZoneStateMachines — snapshot restores landed in the
	// node's copy while every read went to ci's copy, so a follower that
	// installed a snapshot served permanently stale zone data.
	stateMachine := NewZoneStateMachine()
	node.SetStateMachine(stateMachine)

	// Create RPC server with optional TLS listener + AEAD encryption.
	rpcServer, err := NewRPCServer(addr, node, rpcTLS, aead)
	if err != nil {
		return nil, fmt.Errorf("rpc server: %w", err)
	}

	// Create WAL.
	wal, err := NewWAL(dataDir + "/raft-wal")
	if err != nil {
		return nil, fmt.Errorf("wal: %w", err)
	}

	// Install the WAL as the node's durable log persister. The WAL is NOT
	// replayed here — bootstrapState() (in Start, after the snapshot fns are
	// wired) loads the latest snapshot first and then replays only the
	// post-snapshot WAL tail.
	node.SetLogPersister(wal)

	// Create snapshotter — L-6: encrypted at rest if a snapshot key
	// is provided. The hex decode mirrors the transport-AEAD path
	// above; config.Validate already enforces 32-byte hex + key
	// separation from EncryptionKey.
	var snapAeadKey []byte
	if snapshotEncryptionKey != "" {
		key, err := hex.DecodeString(snapshotEncryptionKey)
		if err != nil {
			return nil, fmt.Errorf("invalid snapshot encryption key hex: %w", err)
		}
		if len(key) != 32 {
			return nil, fmt.Errorf("snapshot encryption key must be 32 bytes (%d provided)", len(key))
		}
		snapAeadKey = key
	}
	snapshotter, err := NewSnapshotterEncrypted(dataDir+"/snapshots", snapAeadKey)
	if err != nil {
		return nil, fmt.Errorf("snapshotter: %w", err)
	}

	ci := &ClusterIntegration{
		node:         node,
		stateMachine: stateMachine, // SAME instance the node restores into
		transport:    transport,
		rpcServer:    rpcServer,
		wal:          wal,
		snapshotter:  snapshotter,
		logger:       logger,
		config:       config,
		nodeID:       nodeID,
		peers:        peers,
		stopCh:       make(chan struct{}),
		proposals:    make(map[Index]*pendingProposal),
	}

	return ci, nil
}

// bootstrapState reconstructs durable state at startup: restore the latest
// persisted snapshot (if any) into the store and indices, then replay only the
// WAL entries that follow the snapshot. Called once, before the node starts.
//
// The replayed entries must be applied to the state they were first applied
// to, never to the zones as last written to disk, which already contain them:
// that brought deleted records back and advanced SOA serials (F954). So a
// snapshot always precedes the log. A node with an empty log and no snapshot
// saves one at index 0, holding the zones it starts from.
// An unreadable WAL (ErrWALCorrupt or an I/O error) is returned, not logged:
// booting with an empty log would silently drop fsync-acked, possibly
// committed entries (F162).
func (ci *ClusterIntegration) bootstrapState() error {
	var snapIndex Index
	var base *Snapshot // the zones before log entry 1, when nothing newer exists
	needBase := false

	ci.mu.RLock()
	restore := ci.restoreFn
	snapshot := ci.snapshotFn
	ci.mu.RUnlock()

	if ci.snapshotter != nil {
		// F157: an unreadable snapshot or a failed restore is fatal, like an
		// unreadable WAL. The WAL has been compacted through the snapshot
		// index, so booting without the snapshot misaligns every log index,
		// and booting with its indices but not its state serves an empty store
		// while claiming everything through LastIndex was applied.
		snap, err := ci.snapshotter.Load()
		if err != nil {
			return fmt.Errorf("load raft snapshot: %w", err)
		}
		if snap != nil && snap.LastIndex > 0 {
			if restore != nil {
				if err := restore(snap.Data); err != nil {
					return fmt.Errorf("restore raft snapshot at index %d: %w", snap.LastIndex, err)
				}
			}
			ci.node.lastSnapshot = snap.LastIndex
			ci.node.lastSnapshotTerm = snap.LastTerm
			ci.node.snapshotBytes = snap.Data
			ci.node.lastApplied = snap.LastIndex
			ci.node.commitIndex = snap.LastIndex
			ci.appliedIndex = snap.LastIndex
			ci.lastAppliedTerm = snap.LastTerm
			snapIndex = snap.LastIndex
			ci.logger.Infof("raft: booted from snapshot at index %d (term %d)", snap.LastIndex, snap.LastTerm)
		} else {
			base = snap
			needBase = true
		}
	}

	// Replay only the post-snapshot WAL tail into the log.
	entries, err := ci.wal.ReadAll()
	if err != nil {
		return fmt.Errorf("replay raft WAL: %w", err)
	}
	switch {
	case !needBase:
	case len(entries) == 0:
		// Nothing was ever replicated here: start from the current zones.
		if snapshot == nil {
			break
		}
		data, err := snapshot()
		if err == nil {
			err = ci.snapshotter.Save(&Snapshot{Data: data})
		}
		if err != nil {
			ci.logger.Warnf("raft: saving the initial zones failed: %v; a restart before the first snapshot may replay changes twice", err)
		}
	case base != nil && restore != nil:
		if err := restore(base.Data); err != nil {
			return fmt.Errorf("restore initial raft snapshot: %w", err)
		}
	case snapshot != nil:
		// Written by a release that saved no snapshot on followers.
		ci.logger.Warnf("raft: %d log entries without a snapshot, written by an earlier release, are replayed on top of the zones on disk; compare this node's zones with the leader's (docs/SPECIFICATION.md 10.4)", len(entries))
	}
	for _, e := range entries {
		if e.Index <= snapIndex {
			continue
		}
		// F157: the tail must continue the snapshot without a gap (e.g. a
		// missing snapshot over a compacted WAL); n.log is positional, so a
		// gap would silently shift every index.
		if want := snapIndex + Index(len(ci.node.log)) + 1; e.Index != want {
			return fmt.Errorf("replay raft WAL: entry %d where %d expected (snapshot at %d): log gap", e.Index, want, snapIndex)
		}
		ci.node.log = append(ci.node.log, e)
	}
	return nil
}

// Start starts the Raft integration.
func (ci *ClusterIntegration) Start() error {
	// Reconstruct durable state (snapshot + WAL tail) before the node runs.
	// Refuse to start on an unreadable WAL (F162).
	if err := ci.bootstrapState(); err != nil {
		return err
	}
	ci.booted.Store(true)

	// Start RPC server
	ci.rpcServer.Start()

	// Wire up RPC handlers to use transport
	// In real implementation, node would use ci.transport for outbound RPC

	// Start Raft node
	ci.node.Start()

	// Start commit applier
	ci.wg.Add(1)
	go ci.applyLoop()

	// Start periodic snapshotter
	ci.wg.Add(1)
	go ci.snapshotLoop()

	return nil
}

// snapshotLoop periodically takes a snapshot on every node, so its log is
// bounded and a restart replays only the entries since. The leader's snapshot
// also catches up followers that fell behind, via InstallSnapshot.
func (ci *ClusterIntegration) snapshotLoop() {
	defer ci.wg.Done()
	interval := ci.config.SnapshotInterval
	if interval <= 0 {
		interval = 30 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ci.stopCh:
			return
		case <-t.C:
			ci.takeSnapshot()
		}
	}
}

// takeSnapshot captures a consistent (appliedIndex, zone-store) pair, persists
// it, and compacts the log up to that index. No-op if there's nothing newly
// applied since the last snapshot.
func (ci *ClusterIntegration) takeSnapshot() { ci.saveSnapshot(false) }

// saveSnapshot is takeSnapshot; with refresh it also rewrites the snapshot when
// nothing was applied since, to pick up zones changed outside the log (a config
// reload). Used at shutdown, with the apply loop stopped.
func (ci *ClusterIntegration) saveSnapshot(refresh bool) {
	ci.mu.RLock()
	fn := ci.snapshotFn
	ci.mu.RUnlock()
	if fn == nil {
		return
	}

	// applyMu blocks the apply loop so the store and appliedIndex we read are
	// a coherent pair.
	ci.applyMu.Lock()
	ci.node.mu.Lock()
	idx := ci.appliedIndex
	term, termOK := ci.node.entryTerm(idx)
	already := idx < ci.node.lastSnapshot || (!refresh && idx == ci.node.lastSnapshot)
	gen := ci.snapshotGen
	ci.node.mu.Unlock()
	if already || !termOK {
		ci.applyMu.Unlock()
		return
	}
	data, err := fn()
	ci.applyMu.Unlock()
	if err != nil {
		ci.logger.Warnf("raft: snapshot serialization failed: %v", err)
		return
	}
	// A snapshot from the leader is installed under node.mu, not applyMu. One
	// that landed meanwhile replaced the store while it was being read.
	ci.node.mu.Lock()
	superseded := ci.snapshotGen != gen
	ci.node.mu.Unlock()
	if superseded {
		return
	}

	if ci.snapshotter != nil {
		if err := ci.snapshotter.Save(&Snapshot{Index: idx, Term: term, LastIndex: idx, LastTerm: term, Data: data}); err != nil {
			// F159: do not compact. Without a durable snapshot the WAL
			// prefix is the only on-disk copy of the entries through idx.
			ci.logger.Warnf("raft: persisting snapshot failed, log not compacted: %v", err)
			return
		}
	}
	ci.node.installLeaderSnapshot(idx, term, data)
	ci.logger.Infof("raft: snapshot taken at index %d (term %d, %d bytes); log compacted", idx, term, len(data))
}

// fastForwardApplied is invoked (with ci.node.mu held) after a snapshot is
// installed, advancing the integration's applied index past the snapshot.
func (ci *ClusterIntegration) fastForwardApplied(idx Index) {
	if idx > ci.appliedIndex {
		ci.snapshotGen++
		ci.appliedIndex = idx
		ci.lastAppliedTerm = ci.node.lastSnapshotTerm
		for i, p := range ci.proposals {
			if i <= idx {
				p.result <- errProposalOutcomeUnknown
				delete(ci.proposals, i)
			}
		}
		// The in-memory ledger (ci.stateMachine) only tracks log applies;
		// an installed snapshot went straight to the real zone store via
		// the restore fn. The ledger's pre-snapshot contents are now stale
		// — reset it so GetZoneData returns empty rather than lying.
		// Authoritative reads go through the zone manager, not this ledger.
		ci.stateMachine.reset()
	}
}

// Stop stops the Raft integration. Idempotent — subsequent calls
// return nil without re-closing ci.stopCh (which would panic) or
// re-stopping the child components.
func (ci *ClusterIntegration) Stop() error {
	closed := false
	ci.stopOnce.Do(func() {
		close(ci.stopCh)
		closed = true
	})
	if !closed {
		return nil
	}
	ci.node.Stop()
	ci.rpcServer.Stop()
	ci.wg.Wait()
	if ci.booted.Load() {
		ci.saveSnapshot(true)
	}
	walErr := ci.wal.Close()
	if walErr != nil {
		return fmt.Errorf("close raft WAL: %w", walErr)
	}
	return nil
}

// applyLoop applies committed entries to the state machine.
func (ci *ClusterIntegration) applyLoop() {
	defer ci.wg.Done()

	for {
		select {
		case <-ci.stopCh:
			return
		case <-ci.node.CommitCh():
			// Collect the newly-committed entries under the node lock, then
			// apply them OUTSIDE it. stateMachine.Apply fires the zone-apply
			// hook (which writes through to the real zone store and may do
			// disk I/O); holding the Raft node lock across that would stall
			// heartbeats and replication. appliedIndex is advanced only AFTER
			// each entry's apply completes, so a caller waiting on
			// appliedIndex >= idx is guaranteed the store mutation is done.
			ci.node.mu.Lock()
			commitIdx := ci.node.commitIndex
			start := ci.appliedIndex + 1
			lastSnap := ci.node.lastSnapshot
			var pending []entry
			for i := start; i <= commitIdx; i++ {
				if i <= lastSnap {
					continue
				}
				pos := int(i - lastSnap - 1)
				if pos >= 0 && pos < len(ci.node.log) {
					pending = append(pending, ci.node.log[pos])
				}
			}
			gen := ci.snapshotGen
			ci.node.mu.Unlock()

			for _, e := range pending {
				// applyMu makes (apply-to-store + advance appliedIndex) atomic
				// with respect to snapshot capture, so a snapshot never sees a
				// store mutated past the appliedIndex it records.
				ci.applyMu.Lock()
				// F174: an InstallSnapshot may land while this batch is being
				// applied outside the node lock. The snapshot already contains
				// (and supersedes) every remaining entry of the batch, so they
				// must not be re-applied on top of the restored store.
				ci.node.mu.Lock()
				superseded := ci.snapshotGen != gen
				ci.node.mu.Unlock()
				if superseded {
					ci.applyMu.Unlock()
					break
				}
				var applyErr error
				if e.Term != 0 {
					// F050 (revised): an apply failure means this node's
					// state machine is diverging from the committed log.
					// Advancing appliedIndex anyway would mark the entry
					// "applied" and hide the divergence forever. Instead,
					// retry with backoff (transient I/O errors heal) and,
					// if the node is shutting down, exit without advancing
					// so the entry is re-applied on restart.
					if err := ci.applyWithRetry(e); err != nil {
						ci.applyMu.Unlock()
						return
					}
					applyErr = ci.runApplyHook(e)
				}
				ci.node.mu.Lock()
				if ci.snapshotGen != gen {
					// The snapshot was installed while this entry was being
					// applied, so its restore may have run before this
					// entry's store mutation. Re-establish the snapshot
					// state (under the node lock, serialized with further
					// installs) and keep appliedIndex at the snapshot.
					ci.reapplySnapshotLocked()
					ci.node.mu.Unlock()
					ci.applyMu.Unlock()
					break
				}
				ci.appliedIndex = e.Index
				ci.lastAppliedTerm = e.Term
				ci.resolveProposalLocked(e, applyErr)
				ci.node.mu.Unlock()
				ci.applyMu.Unlock()
			}
		}
	}
}

// resolveProposalLocked hands the outcome of applying e to the caller waiting
// for that index, if any (F958, F959). Caller must hold ci.node.mu.
func (ci *ClusterIntegration) resolveProposalLocked(e entry, applyErr error) {
	p, ok := ci.proposals[e.Index]
	if !ok {
		return
	}
	delete(ci.proposals, e.Index)
	switch {
	case p.term != e.Term:
		p.result <- errProposalLost
	case applyErr != nil:
		p.result <- &ApplyError{Err: applyErr}
	default:
		p.result <- nil
	}
}

// reapplySnapshotLocked restores the node's current snapshot into the store
// and resets the log-apply ledger, discarding a stale entry mutation that
// raced with a snapshot install (F174). Caller must hold ci.node.mu.
func (ci *ClusterIntegration) reapplySnapshotLocked() {
	ci.mu.RLock()
	restore := ci.restoreFn
	ci.mu.RUnlock()
	if restore != nil && len(ci.node.snapshotBytes) > 0 {
		if err := restore(ci.node.snapshotBytes); err != nil {
			ci.logger.Errorf("raft: re-restoring snapshot at %d after a racing apply failed (Sev-1): %v", ci.node.lastSnapshot, err)
		}
	}
	ci.stateMachine.reset()
}

// applyWithRetry applies a committed entry to the state machine, retrying
// with capped exponential backoff on failure. A committed entry MUST
// eventually be applied — skipping it silently diverges this node from the
// cluster. Blocking here is deliberate: appliedIndex stops advancing, which
// is observable (Sev-1 logs, lag metrics) instead of a hidden divergence.
// Returns a non-nil error only when the integration is shutting down.
func (ci *ClusterIntegration) applyWithRetry(e entry) error {
	return applyEntryWithRetry(ci.stateMachine.Apply, e, ci.stopCh, ci.logger)
}

// applyEntryWithRetry is the testable core of applyWithRetry: retries
// apply with capped exponential backoff until it succeeds or stopCh
// closes. Backoff starts at 100ms and caps at 5s.
func applyEntryWithRetry(apply func(entry) error, e entry, stopCh <-chan struct{}, logger *util.Logger) error {
	backoff := 100 * time.Millisecond
	const maxBackoff = 5 * time.Second
	for attempt := 1; ; attempt++ {
		err := apply(e)
		if err == nil {
			if attempt > 1 {
				logger.Warnf("raft: stateMachine.Apply for index=%d succeeded after %d attempts", e.Index, attempt)
			}
			return nil
		}
		logger.Errorf("raft: stateMachine.Apply failed for index=%d term=%d (attempt %d, Sev-1): %v", e.Index, e.Term, attempt, err)
		select {
		case <-stopCh:
			return fmt.Errorf("raft: shutting down with entry index=%d unapplied: %w", e.Index, err)
		case <-time.After(backoff):
		}
		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

// runApplyHook decodes a committed normal entry's ZoneCommand and forwards
// it to the registered apply hook (if any), returning why the zone store
// refused it. Runs outside the Raft node lock.
func (ci *ClusterIntegration) runApplyHook(e entry) error {
	if e.Type != EntryNormal || len(e.Command) == 0 {
		return nil
	}
	ci.mu.RLock()
	hook := ci.applyHook
	ci.mu.RUnlock()
	if hook == nil {
		return nil
	}
	var cmd ZoneCommand
	if err := json.Unmarshal(e.Command, &cmd); err != nil {
		ci.logger.Errorf("raft: apply-hook decode failed for index=%d: %v", e.Index, err)
		return fmt.Errorf("decode command: %w", err)
	}
	return hook(cmd)
}

// IsLeader returns true if this node is the current leader. It reads the
// Raft node's own state: several step-down paths (a newer term seen in a
// response, vote request or AppendEntries) change that state without a
// leadership notification, so a cached flag kept reporting a deposed leader
// as leader alongside the real one.
func (ci *ClusterIntegration) IsLeader() bool {
	ci.node.mu.Lock()
	defer ci.node.mu.Unlock()
	return ci.node.state == StateLeader
}

// ProposeZoneChange proposes a zone change for consensus.
func (ci *ClusterIntegration) ProposeZoneChange(cmd ZoneCommand) error {
	data, err := json.Marshal(cmd)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}

	if err := ci.node.Propose(data, EntryNormal); err != nil {
		return fmt.Errorf("propose: %w", err)
	}

	return nil
}

// ProposeZoneChangeWait replicates cmd through Raft and blocks until it has
// been applied locally (so the zone store reflects it) or the timeout
// elapses. Must be called on the leader — otherwise the underlying propose
// returns a "not leader" error. An *ApplyError means the zone store refused the
// change; any other error after the proposal leaves its outcome open, unless
// the error says that it was discarded.
func (ci *ClusterIntegration) ProposeZoneChangeWait(cmd ZoneCommand, timeout time.Duration) error {
	data, err := json.Marshal(cmd)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	// Registered under the lock that appended the entry, so the apply loop
	// cannot get to it first.
	ci.node.mu.Lock()
	idx, err := ci.node.proposeEntryLocked(data, EntryNormal)
	if err != nil {
		ci.node.mu.Unlock()
		return err
	}
	p := &pendingProposal{term: ci.node.currentTerm, result: make(chan error, 1)}
	if old := ci.proposals[idx]; old != nil {
		// This node lost the entry at idx, and leads again.
		old.result <- errProposalLost
	}
	ci.proposals[idx] = p
	ci.node.mu.Unlock()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-p.result:
		return err
	case <-ci.stopCh:
		err = fmt.Errorf("raft: shutting down before zone change applied")
	case <-timer.C:
		err = fmt.Errorf("raft: zone change at index %d not applied within %s", idx, timeout)
	}
	ci.node.mu.Lock()
	defer ci.node.mu.Unlock()
	if ci.proposals[idx] == p {
		delete(ci.proposals, idx)
		return err
	}
	return <-p.result // resolved at the last moment
}

// AppliedIndex returns the highest log index applied to the state machine.
func (ci *ClusterIntegration) AppliedIndex() Index {
	ci.node.mu.Lock()
	defer ci.node.mu.Unlock()
	return ci.appliedIndex
}

// snapshotAdapter is the StateMachine the node uses solely for Snapshot()/
// Restore() — delegating to the real zone store via cluster-provided funcs.
// Apply is a no-op: committed entries reach the zone store through the apply
// hook (and ci.stateMachine's ledger), not this.
type snapshotAdapter struct {
	snapshot func() ([]byte, error)
	restore  func([]byte) error
}

func (a snapshotAdapter) Apply(entry) error { return nil }

func (a snapshotAdapter) Snapshot() ([]byte, error) {
	if a.snapshot == nil {
		return nil, nil
	}
	return a.snapshot()
}

func (a snapshotAdapter) Restore(data []byte) error {
	if a.restore == nil {
		return nil
	}
	return a.restore(data)
}

// SetSnapshotFns wires the real zone-store snapshot/restore functions. The
// node uses restore on InstallSnapshot receive; the leader uses snapshot to
// produce the payload it sends and persists. Call before Start.
func (ci *ClusterIntegration) SetSnapshotFns(snapshot func() ([]byte, error), restore func([]byte) error) {
	ci.mu.Lock()
	ci.snapshotFn = snapshot
	ci.restoreFn = restore
	ci.mu.Unlock()
	ci.node.SetStateMachine(snapshotAdapter{snapshot: snapshot, restore: restore})
	// When a snapshot is installed, fast-forward our applied index. Set
	// directly (no lock): SetSnapshotFns runs at construction, before Start.
	ci.node.onSnapshotInstalled = ci.fastForwardApplied
	// Persist snapshots received from the leader before they are installed
	// (and the WAL compacted), so a restarted follower boots from them.
	if ci.snapshotter != nil {
		ci.node.snapshotSaver = ci.snapshotter.Save
	}
}

// SetApplyHook installs fn, called with each committed ZoneCommand as it is
// applied on this node (leader and followers alike), so the real DNS zone
// store stays in sync. Fires for every command type, independent of how the
// in-memory ledger models it.
func (ci *ClusterIntegration) SetApplyHook(fn func(ZoneCommand)) {
	ci.SetApplyFunc(func(cmd ZoneCommand) error {
		fn(cmd)
		return nil
	})
}

// SetApplyFunc is SetApplyHook for a hook that reports why the zone store
// refused a command. ProposeZoneChangeWait passes that on to its caller.
func (ci *ClusterIntegration) SetApplyFunc(fn func(ZoneCommand) error) {
	ci.mu.Lock()
	ci.applyHook = fn
	ci.mu.Unlock()
}

// GetLeaderID returns the current leader's node ID. If this node is the
// leader, returns its own ID; otherwise returns the leader ID learned
// via AppendEntries, or "" if no leader has been observed yet.
func (ci *ClusterIntegration) GetLeaderID() NodeID {
	if ci.IsLeader() {
		return ci.nodeID
	}
	return ci.node.LeaderID()
}

// SetDNSAddr sets the DNS (TCP) host:port this node advertises to Raft
// followers ("" advertises none). Call before Start. F562.
func (ci *ClusterIntegration) SetDNSAddr(addr string) {
	ci.node.SetDNSAddr(addr)
}

// LeaderDNSAddr returns the current leader's node ID and the DNS address it
// advertises; see Node.LeaderDNSAddr. F562.
func (ci *ClusterIntegration) LeaderDNSAddr() (NodeID, string) {
	return ci.node.LeaderDNSAddr()
}

// ErrNotLeader is returned by AddNode/RemoveNode when this node is not
// the Raft leader. Callers can read LeaderID to redirect the request
// to the right node. LeaderID is "" if no leader has been observed yet
// (the cluster may be in an election).
type ErrNotLeader struct {
	LeaderID NodeID
}

func (e *ErrNotLeader) Error() string {
	if e.LeaderID == "" {
		return "raft: not the leader; leader unknown (cluster may be in election)"
	}
	return fmt.Sprintf("raft: not the leader; retry against %s", e.LeaderID)
}

// ErrMembershipChangeUnsupported is returned by AddNode/RemoveNode. Runtime
// membership changes via joint consensus are NOT fully implemented: the joint
// configuration is never committed into the peer set (advanceJointConfig is
// never driven), the conf-change entry is appended without being persisted to
// the WAL, and its index ignores the snapshot base — so invoking these would
// wedge all future membership ops and diverge the leader/follower logs (a
// leader-completeness hazard). Rather than silently corrupt the log, these
// entry points fail closed. Change cluster membership by updating cluster.peers
// in the config and performing a rolling restart.
var ErrMembershipChangeUnsupported = errors.New(
	"raft: runtime membership changes are not supported; update cluster.peers in config and restart")

// AddNode is intentionally unsupported at runtime — see
// ErrMembershipChangeUnsupported. It fails closed to avoid log corruption.
func (ci *ClusterIntegration) AddNode(nodeID NodeID, addr string) error {
	return ErrMembershipChangeUnsupported
}

// RemoveNode is intentionally unsupported at runtime — see
// ErrMembershipChangeUnsupported. It fails closed to avoid log corruption.
func (ci *ClusterIntegration) RemoveNode(nodeID NodeID) error {
	return ErrMembershipChangeUnsupported
}

// Stats returns cluster statistics.
//
// ci.appliedIndex is written by applyLoop under ci.node.mu.Lock();
// reading it outside that lock was a data race against the
// concurrent commit applier. While uint64 stores are atomic at the
// hardware level on every platform we target, the Go memory model
// still requires synchronization for cross-goroutine visibility,
// and the race detector flagged this site. Snapshot appliedIndex
// inside the same ci.node.mu critical section that captures
// state and commitIndex — those three values are then a coherent
// view of the same instant.
func (ci *ClusterIntegration) Stats() ClusterStats {
	ci.node.mu.Lock()
	state := ci.node.state
	term := ci.node.currentTerm
	commitIdx := ci.node.commitIndex
	applied := ci.appliedIndex
	ci.node.mu.Unlock()

	return ClusterStats{
		NodeID:       ci.nodeID,
		State:        state.String(),
		Term:         int64(term),
		CommitIndex:  int64(commitIdx),
		AppliedIndex: int64(applied),
		IsLeader:     state == StateLeader,
	}
}

// ClusterStats contains cluster statistics.
type ClusterStats struct {
	NodeID       NodeID
	State        string
	Term         int64
	CommitIndex  int64
	AppliedIndex int64
	IsLeader     bool
}

// PeerReplication holds per-peer replication progress known to this node.
// MatchIndex is only meaningful when this node is the leader (0 otherwise).
type PeerReplication struct {
	ID         NodeID
	Addr       string
	MatchIndex Index
	// InContact reports that a message from the peer arrived within the last
	// peerContactWindow election timeouts.
	InContact bool
}

// Peers returns configured Raft peers with optional match-index progress.
func (ci *ClusterIntegration) Peers() []PeerReplication {
	addrs := ci.transport.PeerAddrs()

	ci.node.mu.Lock()
	match := make(map[NodeID]Index, len(ci.node.matchIndex))
	for id, idx := range ci.node.matchIndex {
		match[id] = idx
	}
	inContact := make(map[NodeID]bool, len(ci.peers))
	for _, id := range ci.peers {
		inContact[id] = ci.node.peerInContactLocked(id, time.Now())
	}
	ci.node.mu.Unlock()

	out := make([]PeerReplication, 0, len(ci.peers))
	for _, id := range ci.peers {
		out = append(out, PeerReplication{
			ID:         id,
			Addr:       addrs[id],
			MatchIndex: match[id],
			InContact:  inContact[id],
		})
	}
	return out
}

// ProposeAddRecord proposes adding a record to a zone.
func (ci *ClusterIntegration) ProposeAddRecord(zone, name string, rrtype uint16, ttl uint32, rdata string) error {
	cmd := ZoneCommand{
		Type:   "add_record",
		Zone:   zone,
		Name:   name,
		RRType: rrtype,
		TTL:    ttl,
		RData:  []string{rdata},
	}
	return ci.ProposeZoneChange(cmd)
}

// ProposeDeleteRecord proposes deleting a record from a zone.
func (ci *ClusterIntegration) ProposeDeleteRecord(zone, name string, rrtype uint16) error {
	cmd := ZoneCommand{
		Type:   "del_record",
		Zone:   zone,
		Name:   name,
		RRType: rrtype,
	}
	return ci.ProposeZoneChange(cmd)
}

// GetZoneData returns zone data from the log-apply ledger. NOTE: this is
// a debugging/introspection view, NOT the authoritative store — it is
// reset after a snapshot install (the snapshot restores the real zone
// store directly). Read zones through the zone manager instead.
func (ci *ClusterIntegration) GetZoneData(zone string) []RecordEntry {
	return ci.stateMachine.GetRecords(zone)
}
