package cluster

import (
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nothingdns/nothingdns/internal/cache"
	"github.com/nothingdns/nothingdns/internal/cluster/raft"
	"github.com/nothingdns/nothingdns/internal/util"
	"github.com/nothingdns/nothingdns/internal/zone"
)

// ConsensusMode defines the consensus protocol for the cluster.
type ConsensusMode string

const (
	ConsensusSWIM ConsensusMode = "swim" // Gossip-based SWIM
	ConsensusRaft ConsensusMode = "raft" // Raft consensus (default, per SPEC §10)
)

// Cluster manages the DNS server cluster.
type Cluster struct {
	config   Config
	nodeList *NodeList
	gossip   *GossipProtocol
	logger   *util.Logger

	// Zone manager for replication
	zoneManager *zone.Manager

	// Config hot-reload callback from leader
	configReloadCallback func(*ClusterConfigJSON) error

	// Raft consensus (when mode = raft)
	raft      *raft.ClusterIntegration
	consensus ConsensusMode

	// Cache integration
	cache *cache.Cache

	// Event handlers
	handlersMu sync.RWMutex
	handlers   []EventHandler

	// Status
	started bool
	mu      sync.RWMutex
	// lifecycleMu serializes Start and Stop. Stop must NOT hold mu while it
	// waits for the gossip/Raft goroutines to exit: those goroutines run
	// event handlers that may call IsStarted/IsHealthy/Stats (F127).
	lifecycleMu sync.Mutex

	// Local health stats for health-based routing
	localHealth NodeHealthStats

	// zoneBatches routes ProposeZoneBatch apply results back to the
	// proposer (F497, zone_batch.go).
	zoneBatches zoneBatchWaiters

	// raftBooting is set while Start rebuilds the zones from the Raft data
	// on disk; restoreZones then leaves the operator's zone files alone.
	raftBooting atomic.Bool
}

// Config configures the cluster.
type Config struct {
	Enabled       bool
	NodeID        string
	BindAddr      string
	BindPort      int
	GossipPort    int
	ConsensusMode ConsensusMode // "raft" (default) or "swim"
	Region        string
	Zone          string
	Weight        int
	SeedNodes     []string
	CacheSync     bool
	HTTPAddr      string
	// DNSAddr is this node's advertised DNS (TCP) host:port, "" for none.
	// In Raft mode the leader sends it to followers in AppendEntries so a
	// follower can forward RFC 2136 UPDATEs to it (F562). It must be a
	// concrete address peers can reach, never a wildcard bind.
	DNSAddr       string
	EncryptionKey string // hex-encoded 32-byte AES-256 key (gossip + Raft RPC)
	// SnapshotEncryptionKey, when set, AES-256-GCM-encrypts Raft
	// snapshot files at rest. hex-encoded 32-byte key, validated by
	// config.Validate to be different from EncryptionKey (L-6).
	SnapshotEncryptionKey string
	// AllowInsecureCluster, when true, permits cluster startup without an
	// EncryptionKey. The default is false: gossip messages carry zone updates
	// and config sync, so plaintext on the cluster plane means a network
	// attacker can forge either. Only set this for single-node/dev setups.
	AllowInsecureCluster bool
	DataDir              string                         // Directory for Raft WAL and snapshots
	Peers                []PeerConfig                   // Raft peer nodes
	ZoneManager          *zone.Manager                  // zone manager for replication
	ConfigReloadCallback func(*ClusterConfigJSON) error // called when leader sends config
	// RPCTLS, when non-nil, wraps the Raft RPC listener and peer dials in
	// (m)TLS. Built by the caller from cluster.rpc.* (config.RPCConfig). nil =
	// plain TCP transport (AEAD via EncryptionKey is still applied).
	RPCTLS *tls.Config
}

// PeerConfig describes a Raft cluster peer.
type PeerConfig struct {
	NodeID string
	Addr   string
}

// EventHandler handles cluster events.
type EventHandler interface {
	OnNodeJoin(node *Node)
	OnNodeLeave(node *Node)
	OnNodeUpdate(node *Node)
	OnCacheInvalid(keys []string)
}

// EventHandlerFunc is a function that implements EventHandler.
type EventHandlerFunc struct {
	OnJoinFunc         func(*Node)
	OnLeaveFunc        func(*Node)
	OnUpdateFunc       func(*Node)
	OnCacheInvalidFunc func([]string)
}

func (f EventHandlerFunc) OnNodeJoin(node *Node) {
	if f.OnJoinFunc != nil {
		f.OnJoinFunc(node)
	}
}

func (f EventHandlerFunc) OnNodeLeave(node *Node) {
	if f.OnLeaveFunc != nil {
		f.OnLeaveFunc(node)
	}
}

func (f EventHandlerFunc) OnNodeUpdate(node *Node) {
	if f.OnUpdateFunc != nil {
		f.OnUpdateFunc(node)
	}
}

func (f EventHandlerFunc) OnCacheInvalid(keys []string) {
	if f.OnCacheInvalidFunc != nil {
		f.OnCacheInvalidFunc(keys)
	}
}

// New creates a new cluster manager.
func New(config Config, logger *util.Logger, dnsCache *cache.Cache) (*Cluster, error) {
	// Generate node ID if not provided
	if config.NodeID == "" {
		config.NodeID = GenerateNodeID()
	}

	// Default to SWIM consensus if not specified
	if config.ConsensusMode == "" {
		config.ConsensusMode = ConsensusSWIM
	}

	// Get local IP if not specified
	if config.BindAddr == "" {
		ip, err := GetLocalIP()
		if err != nil {
			return nil, fmt.Errorf("getting local IP: %w", err)
		}
		config.BindAddr = ip
	}

	c := &Cluster{
		config:               config,
		logger:               logger,
		cache:                dnsCache,
		consensus:            config.ConsensusMode,
		zoneManager:          config.ZoneManager,
		configReloadCallback: config.ConfigReloadCallback,
	}

	// Initialize based on consensus mode
	if config.ConsensusMode == ConsensusRaft {
		// Every replica applies the same log, so zone serials must not depend
		// on the local clock (zone.Manager.SetDeterministicSerials).
		if config.ZoneManager != nil {
			config.ZoneManager.SetDeterministicSerials(true)
		}
		if err := c.initRaft(); err != nil {
			return nil, fmt.Errorf("initializing Raft: %w", err)
		}
	} else {
		if err := c.initGossip(); err != nil {
			return nil, fmt.Errorf("initializing gossip: %w", err)
		}
	}

	return c, nil
}

// initGossip initializes the SWIM gossip protocol.
func (c *Cluster) initGossip() error {
	self := &Node{
		ID:      c.config.NodeID,
		Addr:    c.config.BindAddr,
		Port:    c.config.GossipPort,
		State:   NodeStateAlive,
		Version: 1,
		Meta: NodeMeta{
			Region:   c.config.Region,
			Zone:     c.config.Zone,
			Weight:   c.config.Weight,
			HTTPAddr: c.config.HTTPAddr,
			DNSAddr:  c.config.DNSAddr,
		},
	}

	c.nodeList = NewNodeList(self)

	gossipConfig := DefaultGossipConfig()
	gossipConfig.BindAddr = c.config.BindAddr
	gossipConfig.BindPort = c.config.GossipPort

	if c.config.EncryptionKey != "" {
		key, err := hex.DecodeString(c.config.EncryptionKey)
		if err != nil {
			return fmt.Errorf("decoding cluster encryption key: %w", err)
		}
		if len(key) != 32 {
			return fmt.Errorf("cluster encryption key must be 32 bytes (hex-encoded); got %d bytes", len(key))
		}
		gossipConfig.EncryptionKey = key
	} else if len(c.config.SeedNodes) > 0 && !c.config.AllowInsecureCluster {
		// VULN-005: refuse to start a multi-node cluster in plaintext. Gossip
		// carries zone updates and config sync; a network attacker can forge
		// either. Single-node clusters (no seeds) skip this check since no
		// peer traffic is generated. Dev/test multi-node setups must opt in
		// via cluster.allow_insecure=true.
		return fmt.Errorf("cluster encryption key is required when seed_nodes are configured (set cluster.encryption_key, or cluster.allow_insecure=true for dev)")
	}

	gossip, err := NewGossipProtocol(gossipConfig, c.nodeList, c.config.AllowInsecureCluster)
	if err != nil {
		return fmt.Errorf("creating gossip protocol: %w", err)
	}
	c.gossip = gossip

	// SECURITY: Loud warning when cluster is operating in plaintext mode with
	// non-loopback seed nodes. Any node on the network can join and receive zone
	// updates, cache invalidations, and config sync payloads.
	if c.config.AllowInsecureCluster && len(c.config.SeedNodes) > 0 {
		hasNonLocal := false
		for _, seed := range c.config.SeedNodes {
			if !isLoopbackHost(seed) {
				hasNonLocal = true
				break
			}
		}
		if hasNonLocal {
			c.logger.Warnf("SECURITY: cluster.allow_insecure=true with non-loopback seed nodes — gossip traffic is PLAINTEXT and node identity is UNVERIFIED; set cluster.encryption_key for production deployments")
		}
	}

	gossip.SetCallbacks(
		c.handleNodeJoin,
		c.handleNodeLeave,
		c.handleNodeUpdate,
		c.handleCacheInvalid,
		c.handleZoneUpdate,
		c.handleConfigSync,
	)

	return nil
}

// initRaft initializes the Raft consensus protocol.
func (c *Cluster) initRaft() error {
	if len(c.config.Peers) == 0 {
		return fmt.Errorf("raft consensus requires at least one peer in config")
	}

	// VULN-005 (Raft): refuse to start a Raft cluster in plaintext. Raft RPCs
	// carry zone state and log entries; without the transport encryption key the
	// RPC framing has no AEAD, so any host that can reach the Raft port can inject
	// AppendEntries/InstallSnapshot and replace cluster zone state. The AEAD key
	// doubles as peer authentication — only holders of the shared key can produce
	// frames that decrypt. Mirror the gossip guard: require cluster.encryption_key,
	// or an explicit cluster.allow_insecure=true opt-in for dev/test.
	if c.config.EncryptionKey == "" && !c.config.AllowInsecureCluster {
		return fmt.Errorf("cluster encryption key is required for Raft consensus (set cluster.encryption_key, or cluster.allow_insecure=true for dev)")
	}
	if c.config.EncryptionKey == "" && c.config.AllowInsecureCluster {
		c.logger.Warnf("SECURITY: cluster.allow_insecure=true — Raft RPC transport is PLAINTEXT and UNAUTHENTICATED; any host reaching the Raft port can inject cluster state. Set cluster.encryption_key for production deployments")
	}

	// Build peer list and the NodeID→RPC-address map. Skip an entry that
	// names this node itself: the Raft peer set must EXCLUDE self (quorum is
	// computed as a majority of peers+1), and a node must not try to dial
	// itself for RequestVote/AppendEntries.
	var peerIDs []raft.NodeID
	peerAddrs := make(map[raft.NodeID]string)
	for _, p := range c.config.Peers {
		if p.NodeID == c.config.NodeID {
			continue
		}
		id := raft.NodeID(p.NodeID)
		peerIDs = append(peerIDs, id)
		if p.Addr != "" {
			peerAddrs[id] = p.Addr
		}
	}

	// Create self node entry for nodeList (used for gossip compatibility)
	self := &Node{
		ID:      c.config.NodeID,
		Addr:    c.config.BindAddr,
		Port:    c.config.GossipPort,
		State:   NodeStateAlive,
		Version: 1,
		Meta: NodeMeta{
			Region:   c.config.Region,
			Zone:     c.config.Zone,
			Weight:   c.config.Weight,
			HTTPAddr: c.config.HTTPAddr,
			DNSAddr:  c.config.DNSAddr,
		},
	}
	c.nodeList = NewNodeList(self)

	// Create data directory if not specified
	dataDir := c.config.DataDir
	if dataDir == "" {
		dataDir = "/var/lib/nothingdns/cluster"
	}

	// Determine Raft bind address
	raftAddr := fmt.Sprintf("%s:%d", c.config.BindAddr, c.config.GossipPort)

	// Create Raft cluster integration. L-6 added the optional
	// snapshot-at-rest key; RPCTLS is the optional RPC transport (m)TLS, built
	// from cluster.rpc.* by the caller. It is independent of the mandatory
	// message-level AEAD: when set it adds mutual TLS authentication on top.
	raftNode, err := raft.NewClusterIntegration(
		raft.NodeID(c.config.NodeID),
		peerIDs,
		peerAddrs,
		raftAddr,
		dataDir,
		c.config.EncryptionKey,
		c.config.SnapshotEncryptionKey,
		c.config.RPCTLS,
		c.logger,
	)
	if err != nil {
		return fmt.Errorf("creating Raft node: %w", err)
	}
	c.raft = raftNode
	c.raft.SetDNSAddr(c.config.DNSAddr)

	// Project committed Raft zone commands onto the local zone store so DNS
	// data converges across the cluster.
	c.raft.SetApplyFunc(c.applyRaftZoneCommand)

	// Back Raft snapshots with the real zone store: the leader snapshots the
	// full zone set, and a follower installs it into its own zone store.
	c.raft.SetSnapshotFns(c.snapshotZones, c.restoreZones)

	return nil
}

// Start starts the cluster.
func (c *Cluster) Start() error {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.started {
		return fmt.Errorf("cluster already started")
	}

	if c.consensus == ConsensusRaft {
		// Start Raft consensus
		c.raftBooting.Store(true)
		err := c.raft.Start()
		c.raftBooting.Store(false)
		if err != nil {
			return fmt.Errorf("starting Raft: %w", err)
		}
		c.logger.Infof("Raft cluster started with node ID %s", c.config.NodeID)
		c.logger.Infof("Raft consensus: %s, leader: %v", c.raft.Stats().State, c.raft.IsLeader())
	} else {
		// Start gossip protocol
		if err := c.gossip.Start(); err != nil {
			return fmt.Errorf("starting gossip: %w", err)
		}

		// Join seed nodes
		for _, seed := range c.config.SeedNodes {
			if err := c.gossip.Join(seed); err != nil {
				c.logger.Warnf("Failed to join seed node %s: %v", seed, err)
			} else {
				c.logger.Infof("Joined seed node %s", seed)
			}
		}
		c.logger.Infof("Cluster listening on %s:%d (SWIM)", c.config.BindAddr, c.config.GossipPort)
	}

	c.started = true
	c.logger.Infof("Cluster started with node ID %s", c.config.NodeID)

	return nil
}

// Stop stops the cluster.
func (c *Cluster) Stop() error {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()
	c.mu.Lock()
	if !c.started {
		c.mu.Unlock()
		return nil
	}

	c.started = false
	// Release mu before waiting for the subsystem goroutines: a handler
	// running on the gossip receive loop may call an accessor that takes
	// mu, and gossip.Stop waits for that loop to exit (F127).
	c.mu.Unlock()

	if c.consensus == ConsensusRaft {
		if err := c.raft.Stop(); err != nil {
			c.logger.Warnf("Error stopping Raft: %v", err)
		}
	} else {
		if err := c.gossip.Stop(); err != nil {
			c.logger.Warnf("Error stopping gossip: %v", err)
		}
	}
	c.logger.Info("Cluster stopped")

	return nil
}

// IsStarted returns true if the cluster is started.
func (c *Cluster) IsStarted() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.started
}

// GetNodeID returns the local node ID.
func (c *Cluster) GetNodeID() string {
	return c.config.NodeID
}

// GetNodes returns copies of all cluster nodes.
func (c *Cluster) GetNodes() []Node {
	return c.nodeList.GetAll()
}

// GetAliveNodes returns copies of all alive nodes.
func (c *Cluster) GetAliveNodes() []Node {
	return c.nodeList.GetAlive()
}

// GetNodeCount returns the total number of nodes.
func (c *Cluster) GetNodeCount() int {
	return c.nodeList.Count()
}

// GetAliveCount returns the number of alive nodes.
func (c *Cluster) GetAliveCount() int {
	return c.nodeList.AliveCount()
}

// GetNodeForQuery returns the best node to handle a query using health-based routing.
// Excludes draining nodes (via IsAlive()) and selects the healthiest node
// using weighted random selection. Returns nil if no alive nodes are available.
func (c *Cluster) GetNodeForQuery(excludeSelf bool) *Node {
	exclude := []string{}
	if excludeSelf {
		exclude = append(exclude, c.config.NodeID)
	}
	return c.nodeList.GetBest(exclude)
}

// UpdateNodeHealth updates the health stats for the local node.
// Other nodes will learn about this node's health via periodic gossip.
// Call this periodically (e.g., every 10s) to keep health stats current.
func (c *Cluster) UpdateNodeHealth(health NodeHealthStats) {
	c.localHealth = health
	c.nodeList.UpdateHealth(c.config.NodeID, health)

	// Broadcast to all cluster peers
	if c.gossip != nil && c.IsStarted() {
		if err := c.gossip.BroadcastNodeStats(health); err != nil {
			c.logger.Warnf("Failed to broadcast node health stats: %v", err)
		}
	}
}

// GetNodesWithHealth returns all nodes including their health stats.
// This is used by the API to expose health metrics.
func (c *Cluster) GetNodesWithHealth() []Node {
	return c.nodeList.GetAllWithHealth()
}

// TopologyMember is a cluster member for dashboard/API topology views.
// Role is set in Raft mode (leader/follower/candidate); empty in SWIM mode.
type TopologyMember struct {
	Node
	Role string // "leader", "follower", "candidate", or ""
}

// GetTopologyMembers returns membership for the cluster nodes API and dashboard.
// In Raft mode this is self + configured peers (gossip is not started).
// In SWIM mode this is the live gossip node list.
func (c *Cluster) GetTopologyMembers() []TopologyMember {
	if c.IsRaftMode() {
		return c.raftTopologyMembers()
	}
	nodes := c.nodeList.GetAllWithHealth()
	out := make([]TopologyMember, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, TopologyMember{Node: n})
	}
	return out
}

func (c *Cluster) raftTopologyMembers() []TopologyMember {
	leaderID := c.RaftLeaderID()
	selfRole := "follower"
	if c.raft.IsLeader() {
		selfRole = "leader"
	} else if stats := c.raft.Stats(); stats.State == "Candidate" {
		selfRole = "candidate"
	} else if leaderID != "" && leaderID == c.config.NodeID {
		// Learned leader id equals self but we are not leading yet (transition).
		selfRole = "candidate"
	}

	self := TopologyMember{
		Node: Node{
			ID:      c.config.NodeID,
			Addr:    c.config.BindAddr,
			Port:    c.config.GossipPort,
			State:   NodeStateAlive,
			Version: 1,
			Meta: NodeMeta{
				Region:   c.config.Region,
				Zone:     c.config.Zone,
				Weight:   c.config.Weight,
				HTTPAddr: c.config.HTTPAddr,
				DNSAddr:  c.config.DNSAddr,
			},
			Health: c.localHealth,
		},
		Role: selfRole,
	}

	peers := c.raft.Peers()
	out := make([]TopologyMember, 0, 1+len(peers))
	out = append(out, self)

	// Only the leader exchanges messages with every member. A follower that
	// hears from the leader takes the other followers as alive: it cannot
	// tell, and a leader means a majority is up (F956).
	leaderInContact := false
	for _, p := range peers {
		if string(p.ID) == leaderID && p.InContact {
			leaderInContact = true
		}
	}
	learnedLeader, learnedDNS := c.raft.LeaderDNSAddr()
	for _, p := range peers {
		addr, port := splitHostPort(p.Addr, c.config.GossipPort)
		state := NodeStateAlive
		if !p.InContact && !leaderInContact {
			state = NodeStateSuspect
		}
		role := "follower"
		if leaderID != "" && string(p.ID) == leaderID {
			role = "leader"
		}
		out = append(out, TopologyMember{
			Node: Node{
				ID:    string(p.ID),
				Addr:  addr,
				Port:  port,
				State: state,
				Meta: NodeMeta{
					Region:  c.config.Region,
					Zone:    c.config.Zone,
					Weight:  c.config.Weight,
					DNSAddr: peerDNSAddr(p.ID, learnedLeader, learnedDNS),
				},
			},
			Role: role,
		})
	}

	// Stable order: leader first, then by id.
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Role == "leader" && out[j].Role != "leader" {
			return true
		}
		if out[j].Role == "leader" && out[i].Role != "leader" {
			return false
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// peerDNSAddr is the DNS address a Raft peer advertised, known only for
// the leader (it travels in AppendEntries, F562).
func peerDNSAddr(id, leader raft.NodeID, addr string) string {
	if id == leader {
		return addr
	}
	return ""
}

func splitHostPort(hostport string, defaultPort int) (string, int) {
	if hostport == "" {
		return "", defaultPort
	}
	host, portStr, err := net.SplitHostPort(hostport)
	if err != nil {
		return hostport, defaultPort
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 {
		return host, defaultPort
	}
	return host, port
}

// BroadcastClusterMetrics broadcasts operational metrics to all cluster peers.
// Call this periodically (e.g., every 30s) with the server's current metrics.
func (c *Cluster) BroadcastClusterMetrics(queriesTotal, cacheHits, cacheMisses uint64, qps, latencyAvg, latencyP99 float64, uptime uint64) {
	if c.gossip == nil || !c.IsStarted() {
		return
	}

	metrics := ClusterMetricsPayload{
		QueriesTotal:  queriesTotal,
		QueriesPerSec: qps,
		CacheHits:     cacheHits,
		CacheMisses:   cacheMisses,
		LatencyMsAvg:  latencyAvg,
		LatencyMsP99:  latencyP99,
		UptimeSeconds: uptime,
	}

	if err := c.gossip.BroadcastClusterMetrics(metrics); err != nil {
		c.logger.Warnf("Failed to broadcast cluster metrics: %v", err)
	}
}

// GetClusterMetrics returns aggregated cluster-wide metrics from all known nodes.
func (c *Cluster) GetClusterMetrics() ClusterMetricsPayload {
	if c.gossip == nil {
		return ClusterMetricsPayload{}
	}
	return c.gossip.GetClusterMetrics()
}

// AddEventHandler adds an event handler.
func (c *Cluster) AddEventHandler(handler EventHandler) {
	c.handlersMu.Lock()
	defer c.handlersMu.Unlock()
	c.handlers = append(c.handlers, handler)
}

// RemoveEventHandler removes an event handler.
func (c *Cluster) RemoveEventHandler(handler EventHandler) {
	c.handlersMu.Lock()
	defer c.handlersMu.Unlock()

	for i, h := range c.handlers {
		if sameEventHandler(h, handler) {
			c.handlers = append(c.handlers[:i], c.handlers[i+1:]...)
			return
		}
	}
}

// sameEventHandler reports whether a and b designate the same handler.
//
// EventHandlerFunc is a struct whose four methods have VALUE receivers, so
// EventHandlerFunc{...} satisfies EventHandler on its own and passing the
// value is the idiomatic usage — AddEventHandler accepts it unchanged. A
// struct carrying func fields is not ==-comparable (func values compare only
// against nil), which is why this helper uses reflection at all.
//
// reflect.Value.Pointer is defined only for Chan, Func, Map, Ptr, Slice and
// UnsafePointer. Calling it on a struct Value panics with "reflect: call of
// reflect.Value.Pointer on struct Value", so the struct case is compared
// field by field instead, using each func field's code pointer.
func sameEventHandler(a, b EventHandler) bool {
	av, bv := reflect.ValueOf(a), reflect.ValueOf(b)
	if !av.IsValid() || !bv.IsValid() || av.Type() != bv.Type() {
		return false
	}

	switch av.Kind() {
	case reflect.Chan, reflect.Func, reflect.Map, reflect.Ptr, reflect.Slice, reflect.UnsafePointer:
		// Pointer-kind handlers (what every caller registered before) are
		// identical iff they refer to the same address.
		return av.Pointer() == bv.Pointer()

	case reflect.Struct:
		for i := 0; i < av.NumField(); i++ {
			af, bf := av.Field(i), bv.Field(i)
			if af.Kind() == reflect.Func {
				// Two nil funcs both report 0 here, so nil==nil stays true.
				if af.Pointer() != bf.Pointer() {
					return false
				}
				continue
			}
			if !af.Comparable() || !bf.Comparable() {
				return false
			}
			if af.Interface() != bf.Interface() {
				return false
			}
		}
		return true

	default:
		return false
	}
}

// snapshotHandlers returns a copy of the registered handlers so callbacks can
// be dispatched WITHOUT holding handlersMu.
//
// Handlers run arbitrary caller-supplied code. Dispatching them under RLock
// made the lock effectively non-reentrant from a handler's point of view: a
// handler that called AddEventHandler or RemoveEventHandler would request the
// write lock while the same goroutine already held the read lock. sync.RWMutex
// is not reentrant, so the goroutine blocks forever — and because these
// callbacks run on the gossip receive path, a single such handler wedges the
// whole node's event processing.
//
// Snapshotting first also means a handler may freely register or remove
// handlers (including itself) from inside a callback without corrupting the
// iteration: this dispatch sees the set that was registered when the event
// arrived, and the change takes effect from the next event.
func (c *Cluster) snapshotHandlers() []EventHandler {
	c.handlersMu.RLock()
	defer c.handlersMu.RUnlock()
	if len(c.handlers) == 0 {
		return nil
	}
	out := make([]EventHandler, len(c.handlers))
	copy(out, c.handlers)
	return out
}

// InvalidateCache broadcasts cache invalidation to all nodes.
func (c *Cluster) InvalidateCache(keys []string) error {
	if !c.config.CacheSync {
		return nil
	}

	// In Raft mode, cache sync is handled via the gossip fallback for cache invalidation
	// (zone changes go through Raft consensus, cache invalidation is best-effort)
	if c.consensus == ConsensusRaft {
		// Raft handles zone consistency; cache invalidation uses gossip fallback
		if c.gossip != nil {
			return c.gossip.BroadcastCacheInvalidation(keys)
		}
		return nil
	}

	// Gossip mode
	if c.gossip != nil {
		return c.gossip.BroadcastCacheInvalidation(keys)
	}
	return nil
}

// BroadcastZoneUpdate propagates a zone update to all follower nodes.
// Only the leader calls this to push changes to followers.
func (c *Cluster) BroadcastZoneUpdate(zoneName, action string, serial uint32, records []ZoneRecord, deletedKeys []string) error {
	if c.gossip == nil {
		return fmt.Errorf("gossip protocol not initialized")
	}

	payload := ZoneUpdatePayload{
		ZoneName:    zoneName,
		Action:      action,
		Serial:      serial,
		Records:     records,
		DeletedKeys: deletedKeys,
	}

	return c.gossip.BroadcastZoneUpdate(payload)
}

// GetLeader returns the current cluster leader's node ID and whether a leader exists.
func (c *Cluster) GetLeader() (leaderID string, ok bool) {
	if c.consensus == ConsensusRaft && c.raft != nil {
		id := string(c.raft.GetLeaderID())
		return id, id != ""
	}
	if c.gossip != nil {
		id := c.gossip.GetLeader()
		return id, id != ""
	}
	return "", false
}

// AdvertisedDNSAddr returns this node's advertised DNS (TCP) host:port
// (Config.DNSAddr), "" when it advertises none. F562.
func (c *Cluster) AdvertisedDNSAddr() string {
	return c.config.DNSAddr
}

// LeaderDNSAddr returns the current Raft leader's node ID and the DNS (TCP)
// host:port it advertises (F562, RFC 2136 §6 UPDATE forwarding). addr is ""
// when no leader is known or the leader advertises no address; ok is false
// outside Raft mode or when no leader is known. A leader reports itself.
func (c *Cluster) LeaderDNSAddr() (leaderID, addr string, ok bool) {
	if !c.IsRaftMode() {
		return "", "", false
	}
	id, a := c.raft.LeaderDNSAddr()
	return string(id), a, id != ""
}

// IsLeader returns true if this node is the cluster leader.
func (c *Cluster) IsLeader() bool {
	if c.consensus == ConsensusRaft && c.raft != nil {
		return c.raft.IsLeader()
	}
	if c.gossip != nil {
		return c.gossip.IsLeader()
	}
	return false
}

// DetectSplitBrain checks for split-brain conditions in the cluster.
// Returns true if this node should step down due to split-brain detected.
func (c *Cluster) DetectSplitBrain() bool {
	if c.consensus == ConsensusRaft && c.raft != nil {
		return false
	}
	if c.gossip != nil {
		return c.gossip.DetectSplitBrain()
	}
	return false
}

// StartDraining initiates graceful node draining.
// The node stops accepting new queries and broadcasts its draining state to all peers.
// Other nodes will exclude this node from query routing (via IsAlive() = false).
// Call CompleteDraining() once all in-flight queries have finished.
func (c *Cluster) StartDraining() error {
	c.mu.Lock()
	if !c.started {
		c.mu.Unlock()
		return fmt.Errorf("cluster not started")
	}
	c.mu.Unlock()

	// Update local node state to draining. Must go through
	// UpdateSelfState — UpdateState rejects mutations of self (that's
	// the peer-authoritative path and shouldn't accept a remote-
	// requested self-state change). Pre-fix the local self.State
	// silently stayed Alive, while every peer got told we were
	// Draining.
	c.nodeList.UpdateSelfState(NodeStateDraining)

	// Broadcast draining state to all peers
	if c.gossip != nil {
		if err := c.gossip.BroadcastDraining(true, 0); err != nil {
			c.logger.Warnf("Failed to broadcast draining state: %v", err)
		}
	}

	c.logger.Infof("Node draining initiated, cluster peers notified")
	return nil
}

// CompleteDraining completes the draining process and optionally leaves the cluster.
// If leaveCluster=true, the node removes itself from the cluster and can shut down.
// If leaveCluster=false, the node exits draining state and resumes normal operation.
func (c *Cluster) CompleteDraining(leaveCluster bool) error {
	if leaveCluster {
		// Broadcast that we're leaving the cluster. There is no separate
		// leave message: peers treat Draining=false as "back to alive" and
		// would resume routing queries here (F128), so re-announce
		// Draining=true to keep this node out of their routing pools.
		if c.gossip != nil {
			if err := c.gossip.BroadcastDraining(true, 0); err != nil {
				c.logger.Warnf("Failed to broadcast node leave: %v", err)
			}
		}
		// Remove self from node list
		self := c.nodeList.GetSelf()
		c.nodeList.Remove(self.ID)
		c.logger.Infof("Node left the cluster after draining")
	} else {
		// Exit draining state — back to alive. Same UpdateSelfState
		// requirement as StartDraining; UpdateState refuses self.
		c.nodeList.UpdateSelfState(NodeStateAlive)
		if c.gossip != nil {
			if err := c.gossip.BroadcastDraining(false, 0); err != nil {
				c.logger.Warnf("Failed to broadcast draining exit: %v", err)
			}
		}
		c.logger.Infof("Node draining cancelled, back to normal operation")
	}
	return nil
}

// BroadcastConfigUpdate propagates a config update to all follower nodes.
// Only the leader calls this to push config changes to followers.
func (c *Cluster) BroadcastConfigUpdate(configSHA256 string, clusterConfig *ClusterConfigJSON) error {
	if c.gossip == nil {
		return fmt.Errorf("gossip protocol not initialized")
	}

	selfID := c.gossip.GetSelfID()
	payload := ConfigSyncPayload{
		ConfigSHA256:  configSHA256,
		Timestamp:     time.Now(),
		NodeID:        selfID,
		ClusterConfig: clusterConfig,
	}

	return c.gossip.BroadcastConfigUpdate(payload)
}

// InvalidateCacheLocal invalidates cache entries locally.
func (c *Cluster) InvalidateCacheLocal(keys []string) {
	if c.cache == nil {
		return
	}

	for _, key := range keys {
		// Use DeleteLocal to avoid triggering another broadcast
		c.cache.DeleteLocal(key)
	}

	c.logger.Debugf("Invalidated %d cache entries from cluster", len(keys))
}

// IsHealthy returns true if the cluster is healthy (has quorum).
func (c *Cluster) IsHealthy() bool {
	c.mu.RLock()
	started := c.started
	c.mu.RUnlock()

	if !started {
		return true // Single node mode is always healthy
	}

	alive := c.nodeList.AliveCount()
	total := c.nodeList.Count()

	// Need majority of nodes to be alive
	return alive >= (total/2)+1
}

// Stats returns cluster statistics.
func (c *Cluster) Stats() Stats {
	stats := Stats{
		NodeID:        c.config.NodeID,
		ConsensusMode: c.consensus,
		NodeCount:     c.nodeList.Count(),
		AliveCount:    c.nodeList.AliveCount(),
		IsHealthy:     c.IsHealthy(),
	}

	if c.consensus == ConsensusRaft {
		stats.IsLeader = c.raft.IsLeader()
		stats.RaftStats = c.raft.Stats()
		// Gossip nodeList only holds self in Raft mode; surface configured
		// membership so status/dashboard counts match the peer set.
		members := c.raftTopologyMembers()
		stats.NodeCount = len(members)
		alive := 0
		for _, m := range members {
			if m.State == NodeStateAlive {
				alive++
			}
		}
		stats.AliveCount = alive
		stats.IsHealthy = alive >= (stats.NodeCount/2)+1
	} else {
		stats.GossipStats = c.gossip.Stats()
	}

	return stats
}

// handleNodeJoin handles a node join event.
func (c *Cluster) handleNodeJoin(node *Node) {
	c.logger.Infof("Node joined: %s (%s)", node.ID, node.Addr)

	for _, handler := range c.snapshotHandlers() {
		handler.OnNodeJoin(node)
	}
}

// JoinSeed attempts to join an existing cluster via a seed node.
// In SWIM/gossip mode, uses the gossip protocol.
// In Raft consensus mode, dynamic joining is not supported.
//
// The cluster MUST be started (so the UDP listener is bound) before
// calling JoinSeed. Calling it on a non-started cluster used to
// nil-deref inside the gossip layer (gp.conn = nil before Start).
// We now return a clear error instead.
func (c *Cluster) JoinSeed(seedAddr string) error {
	if c.consensus == ConsensusRaft {
		return fmt.Errorf("dynamic node joining not supported in Raft consensus mode; use static cluster configuration")
	}
	if c.gossip == nil || !c.IsStarted() {
		return fmt.Errorf("cluster must be started before JoinSeed")
	}
	return c.gossip.Join(seedAddr)
}

// RaftLeaderID returns the current Raft leader's node ID, or "" if not in
// Raft mode or no leader has been observed yet.
func (c *Cluster) RaftLeaderID() string {
	if c.consensus != ConsensusRaft || c.raft == nil {
		return ""
	}
	return string(c.raft.GetLeaderID())
}

// IsRaftMode reports whether the cluster runs Raft consensus (as opposed to
// gossip/SWIM). Zone writes are replicated through Raft only in this mode.
func (c *Cluster) IsRaftMode() bool {
	return c.consensus == ConsensusRaft && c.raft != nil
}

// SetZoneApplyFunc registers the callback that projects committed Raft zone
// commands onto the real zone store. No-op outside Raft mode.
func (c *Cluster) SetZoneApplyFunc(fn func(raft.ZoneCommand)) {
	if c.raft != nil {
		c.raft.SetApplyHook(fn)
	}
}

// IsNotLeaderError reports whether err is a "not the leader" error and, if
// so, returns the known leader's node ID (may be empty during an election).
func (c *Cluster) IsNotLeaderError(err error) (string, bool) {
	var nl *raft.ErrNotLeader
	if errors.As(err, &nl) {
		return string(nl.LeaderID), true
	}
	return "", false
}

// proposeZoneChange replicates a zone mutation through Raft and waits for it
// to be applied locally. Returns *raft.ErrNotLeader (with the known leader)
// when called on a follower.
func (c *Cluster) proposeZoneChange(cmd raft.ZoneCommand) error {
	if !c.IsRaftMode() {
		return fmt.Errorf("cluster is not in Raft mode")
	}
	if !c.raft.IsLeader() {
		return &raft.ErrNotLeader{LeaderID: c.raft.GetLeaderID()}
	}
	return c.raft.ProposeZoneChangeWait(cmd, 5*time.Second)
}

// ProposeAddRecord replicates an add-record mutation through Raft.
func (c *Cluster) ProposeAddRecord(zoneName, name, rtype, class string, ttl uint32, data string) error {
	return c.proposeZoneChange(raft.ZoneCommand{
		Type: "add_record", Zone: zoneName, Name: name,
		RRTypeStr: rtype, Class: class, TTL: ttl, RData: []string{data},
	})
}

// ProposeDeleteRecord replicates a delete-record mutation through Raft.
func (c *Cluster) ProposeDeleteRecord(zoneName, name, rtype string) error {
	return c.proposeZoneChange(raft.ZoneCommand{
		Type: "del_record", Zone: zoneName, Name: name, RRTypeStr: rtype,
	})
}

// ProposeDeleteRecordData replicates the deletion of the single RR
// name+type+data through Raft (F418). It reuses the "del_record" command with
// RData set, so the Raft log/wire format gains no new command type: a node
// applying an old-format del_record (no RData) still deletes the whole RRset,
// and one carrying RData deletes only the matching RR via
// zone.Manager.DeleteRecordData. Rolling-upgrade note: a node running a
// release that predates F418 ignores RData and deletes the whole RRset, so
// upgrade every node before issuing per-record deletes.
func (c *Cluster) ProposeDeleteRecordData(zoneName, name, rtype, data string) error {
	if strings.TrimSpace(data) == "" {
		return fmt.Errorf("record data is required to delete a single record")
	}
	return c.proposeZoneChange(raft.ZoneCommand{
		Type: "del_record", Zone: zoneName, Name: name, RRTypeStr: rtype,
		RData: []string{data},
	})
}

// ProposeUpdateRecord replicates an update-record mutation through Raft.
func (c *Cluster) ProposeUpdateRecord(zoneName, name, rtype, oldData, class string, ttl uint32, data string) error {
	return c.proposeZoneChange(raft.ZoneCommand{
		Type: "update_record", Zone: zoneName, Name: name, RRTypeStr: rtype,
		OldData: oldData, Class: class, TTL: ttl, RData: []string{data},
	})
}

// ProposeCreateZone replicates a zone-creation through Raft.
func (c *Cluster) ProposeCreateZone(name string, ttl uint32, adminEmail string, nameservers []string) error {
	return c.proposeZoneChange(raft.ZoneCommand{
		Type: "create_zone", Zone: name, TTL: ttl,
		AdminEmail: adminEmail, Nameservers: nameservers,
	})
}

// ProposeDeleteZone replicates a zone-deletion through Raft.
func (c *Cluster) ProposeDeleteZone(name string) error {
	return c.proposeZoneChange(raft.ZoneCommand{Type: "delete_zone", Zone: name})
}

// AddNodeViaLeader proposes adding a node to the Raft cluster. Only
// works in Raft consensus mode and only on the current leader. When
// called on a follower returns *raft.ErrNotLeader carrying the known
// leader's node ID so the caller can retry directly against it.
func (c *Cluster) AddNodeViaLeader(nodeID raft.NodeID, addr string) error {
	if c.consensus != ConsensusRaft || c.raft == nil {
		return fmt.Errorf("not using Raft consensus")
	}
	return c.raft.AddNode(nodeID, addr)
}

// RemoveNodeViaLeader proposes removing a node from the Raft cluster.
// Same redirect semantics as AddNodeViaLeader.
func (c *Cluster) RemoveNodeViaLeader(nodeID raft.NodeID) error {
	if c.consensus != ConsensusRaft || c.raft == nil {
		return fmt.Errorf("not using Raft consensus")
	}
	return c.raft.RemoveNode(nodeID)
}

// LeaveCluster initiates graceful departure from the cluster.
// Drains active connections before closing the gossip/raft transport.
func (c *Cluster) LeaveCluster() error {
	if err := c.StartDraining(); err != nil {
		return fmt.Errorf("draining: %w", err)
	}
	return c.CompleteDraining(true)
}

// handleNodeLeave handles a node leave event.
func (c *Cluster) handleNodeLeave(node *Node) {
	c.logger.Infof("Node left: %s (%s)", node.ID, node.Addr)

	for _, handler := range c.snapshotHandlers() {
		handler.OnNodeLeave(node)
	}
}

// handleNodeUpdate handles a node update event.
func (c *Cluster) handleNodeUpdate(node *Node) {
	c.logger.Debugf("Node updated: %s (state: %s)", node.ID, node.State)

	for _, handler := range c.snapshotHandlers() {
		handler.OnNodeUpdate(node)
	}
}

// handleCacheInvalid handles cache invalidation from other nodes.
func (c *Cluster) handleCacheInvalid(keys []string) {
	c.logger.Debugf("Received cache invalidation for %d keys", len(keys))
	c.InvalidateCacheLocal(keys)

	for _, handler := range c.snapshotHandlers() {
		handler.OnCacheInvalid(keys)
	}
}

// snapshotZones serializes the FULL zone store (every zone the manager holds,
// including ones loaded from disk at boot) as a name→BIND-text map. This is the
// Raft snapshot payload: a node that installs it gets the leader's entire zone
// state, which is how disk-loaded zones reach a follower that doesn't have them
// on its own disk.
func (c *Cluster) snapshotZones() ([]byte, error) {
	if c.zoneManager == nil {
		return nil, fmt.Errorf("zoneManager not configured")
	}
	out := make(map[string]string)
	for name, z := range c.zoneManager.List() {
		txt, err := zone.WriteZone(z)
		if err != nil {
			return nil, fmt.Errorf("export zone %s: %w", name, err)
		}
		out[name] = txt
	}
	return json.Marshal(out)
}

// logStoredZoneWarnings logs what ParseStored skipped in replicated zone
// data and a ValidateStored warning, so the operator can fix the zone.
func (c *Cluster) logStoredZoneWarnings(source string, z *zone.Zone, warning string) {
	for _, w := range z.Warnings {
		c.logger.Warnf("zone %s from %s: %s", z.Origin, source, w)
	}
	if warning != "" {
		c.logger.Warnf("zone %s from %s: %s", z.Origin, source, warning)
	}
}

// restoreZones installs a snapshot produced by snapshotZones into the local
// zone store. A Raft snapshot carries the COMPLETE state machine, so this
// REPLACES the local zone set rather than merging into it: a zone absent from
// the payload was deleted on the leader and must not survive here.
//
// Merging resurrected such a zone on every follower that had to catch up via
// snapshot — the case snapshots exist for, because the log entry carrying the
// delete has already been compacted off the leader by then, so nothing else
// ever removes it and the follower serves data the leader no longer has.
//
// Removal goes through Manager.DeleteZone, the same call the log-replayed
// delete_zone path (applyRaftZoneCommand) makes, so installing a snapshot and
// replaying the equivalent log entry have identical semantics — including
// leaving an operator's zone file on disk when it lives outside zone_dir.
//
// At start (raftBooting) the files were just read, and one that the snapshot
// does not account for is an operator's work, not a missed delete: such a zone
// is not served, but its file stays (F955).
func (c *Cluster) restoreZones(data []byte) error {
	if c.zoneManager == nil {
		return fmt.Errorf("zoneManager not configured")
	}
	var in map[string]string
	if err := json.Unmarshal(data, &in); err != nil {
		return fmt.Errorf("unmarshal snapshot: %w", err)
	}

	// Parse every zone before mutating anything, so a payload that is
	// malformed part-way through leaves the existing state untouched instead
	// of half-replaced.
	parsed := make(map[string]*zone.Zone, len(in))
	for name, txt := range in {
		// ParseStored, not ParseFile: the payload is replicated state, and a
		// record an earlier release accepted but cannot be served must not
		// keep this node from installing the snapshot (and so from starting).
		// It is skipped with a warning; it was never answered anyway.
		z, err := zone.ParseStored(name, strings.NewReader(txt))
		if err != nil {
			return fmt.Errorf("parse zone %s: %w", name, err)
		}
		// Round 026: an originless payload parses with Origin "." and would
		// install as the root zone — this node would then answer
		// authoritatively for every name. Aborting here, like a parse
		// error, keeps the parse-before-mutate contract: the existing
		// state stays untouched.
		warning, err := z.ValidateStored()
		if err != nil {
			return fmt.Errorf("parse zone %s: %w", name, err)
		}
		c.logStoredZoneWarnings("raft snapshot", z, warning)
		parsed[normalizeClusterZoneName(name)] = z
	}

	// Drop zones the leader no longer has.
	booting := c.raftBooting.Load()
	for name := range c.zoneManager.List() {
		if _, ok := parsed[normalizeClusterZoneName(name)]; ok {
			continue
		}
		if path := c.zoneManager.ZoneFile(name); booting && path != "" {
			c.logger.Warnf("zone %s from %s is not part of the cluster's state and is not served; the file was kept. Create the zone through the API, or reload the configuration on every node", name, path)
			c.zoneManager.RemoveZones(name)
			continue
		}
		if err := c.zoneManager.DeleteZone(name); err != nil {
			return fmt.Errorf("removing zone %s absent from snapshot: %w", name, err)
		}
	}

	// LoadZone deliberately does not fire the manager's mutation hook, but a
	// snapshot install IS a mutation: without the notification query routing
	// (and KV persistence) keep the pre-snapshot zone objects and the node
	// answers from data the snapshot replaced (F342).
	for _, z := range parsed {
		c.installRestoredZone(z, booting)
	}
	return nil
}

// installRestoredZone replaces a zone with its snapshot version and keeps it
// tied to its zone file (F955). Installed without the file, the zone's later
// changes no longer reached it, so a config reload went back to old data.
func (c *Cluster) installRestoredZone(z *zone.Zone, booting bool) {
	path := c.zoneManager.ZoneFile(z.Origin)
	write := true
	if old, ok := c.zoneManager.Get(z.Origin); ok && path != "" {
		oldText, oldErr := zone.WriteZone(old)
		newText, newErr := zone.WriteZone(z)
		if oldErr == nil && newErr == nil && oldText == newText {
			write = false // rewriting it would only drop its comments
		} else if booting && old.SOA != nil && z.SOA != nil && !zone.SerialIsNewer(z.SOA.Serial, old.SOA.Serial) {
			// Either the log replay that follows brings the zone up to the
			// file, or the file was edited while the node was down.
			write = false
			c.logger.Warnf("zone %s: %s (serial %d) is not at the cluster's last snapshot (serial %d). Later cluster changes are applied next; an edit made to the file while this node was down is not used", z.Origin, path, old.SOA.Serial, z.SOA.Serial)
		}
	}
	c.zoneManager.LoadZone(z, path)
	if write {
		if err := c.zoneManager.PersistZone(z.Origin); err != nil {
			c.logger.Warnf("zone %s: writing the restored zone to disk failed: %v", z.Origin, err)
		}
	}
	c.zoneManager.NotifyMutated(z.Origin)
}

// normalizeClusterZoneName matches zone.Manager's internal key form (lowercase,
// fully qualified with a trailing dot) so snapshot keys and manager keys are
// compared on the same footing. zone.normalizeZoneName is package-private, and
// Manager.Get is an exact map lookup, so an unnormalized comparison would make
// every zone look absent from the payload.
func normalizeClusterZoneName(name string) string {
	name = strings.TrimSpace(strings.ToLower(name))
	if name == "" {
		return ""
	}
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	return name
}

// applyRaftZoneCommand projects a committed Raft ZoneCommand onto the local
// zone store. Runs on every node (leader and followers) as entries are
// applied, so all replicas converge to the same DNS data. Errors are logged,
// not fatal — a single bad command must not stall the apply loop — and returned
// for the caller that proposed the command.
func (c *Cluster) applyRaftZoneCommand(cmd raft.ZoneCommand) error {
	if c.zoneManager == nil {
		c.logger.Warnf("raft apply: zoneManager not configured, ignoring %s for %s", cmd.Type, cmd.Zone)
		return errors.New("zoneManager not configured")
	}
	data := ""
	if len(cmd.RData) > 0 {
		data = cmd.RData[0]
	}
	// F497: an atomic zone batch travels as a create_zone envelope (see the
	// rolling-upgrade note in zone_batch.go) and is applied all-or-nothing.
	if batch, isBatch, decodeErr := decodeZoneBatch(cmd); isBatch {
		return c.applyZoneBatchCommand(cmd, batch, decodeErr)
	}
	// #19: an SOA edit is a create_zone envelope without nameservers (see
	// zone_soa.go); with nameservers the payload sets the new zone's SOA.
	soaPayload, hasSOA, soaErr := decodeZoneSOA(cmd)
	if hasSOA && len(cmd.Nameservers) == 0 {
		return c.applyZoneSOACommand(cmd, soaPayload, soaErr)
	}
	class := cmd.Class
	if class == "" {
		class = "IN"
	}
	var err error
	switch cmd.Type {
	case "add_record":
		err = c.zoneManager.AddRecord(cmd.Zone, zone.Record{
			Name: cmd.Name, Type: cmd.RRTypeStr, TTL: cmd.TTL, Class: class, RData: data,
		})
	case "del_record":
		// F418: RData scopes the delete to one RR; an old-format command
		// (no RData) keeps its whole-RRset meaning.
		if strings.TrimSpace(data) != "" {
			err = c.zoneManager.DeleteRecordData(cmd.Zone, cmd.Name, cmd.RRTypeStr, data)
		} else {
			err = c.zoneManager.DeleteRecord(cmd.Zone, cmd.Name, cmd.RRTypeStr)
		}
	case "update_record":
		err = c.zoneManager.UpdateRecord(cmd.Zone, cmd.Name, cmd.RRTypeStr, cmd.OldData, zone.Record{
			Name: cmd.Name, Type: cmd.RRTypeStr, TTL: cmd.TTL, Class: class, RData: data,
		})
	case "create_zone":
		ttl := cmd.TTL
		if ttl == 0 {
			ttl = 3600
		}
		if len(cmd.Nameservers) == 0 {
			c.logger.Warnf("raft apply: create_zone for %s missing nameservers", cmd.Zone)
			return errors.New("zone has no nameservers")
		}
		soa := &zone.SOARecord{
			TTL: ttl, MName: cmd.Nameservers[0], RName: cmd.AdminEmail,
			Serial: 1, Refresh: 3600, Retry: 600, Expire: 604800, Minimum: 86400,
		}
		if hasSOA {
			// The proposer validated the timers; a payload this node cannot
			// read leaves the defaults, as on a node that predates it.
			if soaErr == nil {
				timers := soaPayload.Update
				timers.MName, timers.RName, timers.TTL = nil, nil, nil
				err = timers.ApplyTo(soa, cmd.Zone)
			}
			if soaErr != nil || err != nil {
				c.logger.Warnf("raft apply: create_zone %s: SOA fields ignored: %v", cmd.Zone, errors.Join(soaErr, err))
				err = nil
			}
		}
		var ns []zone.NSRecord
		for _, n := range cmd.Nameservers {
			ns = append(ns, zone.NSRecord{TTL: ttl, NSDName: n})
		}
		err = c.zoneManager.CreateZone(cmd.Zone, ttl, soa, ns)
	case "delete_zone":
		err = c.zoneManager.DeleteZone(cmd.Zone)
	default:
		c.logger.Warnf("raft apply: unknown command type %q for zone %s", cmd.Type, cmd.Zone)
		return fmt.Errorf("unknown command type %q", cmd.Type)
	}
	if err != nil {
		c.logger.Warnf("raft apply: %s on zone %s failed: %v", cmd.Type, cmd.Zone, err)
	}
	return err
}

// handleZoneUpdate processes zone update messages received via gossip.
// Leader propagates zone changes; followers apply them locally.
func (c *Cluster) handleZoneUpdate(payload ZoneUpdatePayload) {
	c.logger.Debugf("Received zone update for %s (action=%s, serial=%d)", payload.ZoneName, payload.Action, payload.Serial)

	if c.zoneManager == nil {
		c.logger.Warnf("zoneManager not configured, ignoring zone update for %s", payload.ZoneName)
		return
	}

	switch payload.Action {
	case "full", "reload":
		// Full zone transfer — parse and reload zone data
		if payload.RawZone != nil {
			z, err := zone.ParseStored(payload.ZoneName, bytes.NewReader(payload.RawZone))
			if err != nil {
				c.logger.Warnf("Failed to parse zone %s from gossip: %v", payload.ZoneName, err)
				return
			}
			// Round 026: same integrity bar as the snapshot install — an
			// originless gossip payload would install as the root zone and
			// claim every name. Drop the payload like a parse failure.
			warning, err := z.ValidateStored()
			if err != nil {
				c.logger.Warnf("Ignoring invalid zone %s from gossip: %v", payload.ZoneName, err)
				return
			}
			c.logStoredZoneWarnings("gossip", z, warning)
			// LoadZone does not fire the mutation hook; notify so query
			// routing and KV persistence adopt the new zone object (F450,
			// same shape as F342).
			c.zoneManager.LoadZone(z, "")
			c.zoneManager.NotifyMutated(z.Origin)
			c.logger.Infof("Zone %s reloaded via gossip (serial=%d)", payload.ZoneName, payload.Serial)
		}
	case "add":
		// Incremental add — apply record changes
		for _, rec := range payload.Records {
			record := zone.Record{
				Name:  rec.Name,
				TTL:   rec.TTL,
				Class: rec.Class,
				Type:  rec.Type,
				RData: rec.RData,
			}
			if err := c.zoneManager.AddRecord(payload.ZoneName, record); err != nil {
				c.logger.Warnf("Failed to add record %s %s via gossip: %v", rec.Name, rec.Type, err)
			}
		}
	case "delete":
		// Incremental delete — remove records
		for _, key := range payload.DeletedKeys {
			// Extract record name and type from key (format: "name/type")
			parts := splitKey(key)
			if len(parts) == 2 {
				if err := c.zoneManager.DeleteRecord(payload.ZoneName, parts[0], parts[1]); err != nil {
					c.logger.Warnf("Failed to delete record %s via gossip: %v", key, err)
				}
			}
		}
	}
}

// splitKey splits a "name/type" key into name and type components.
func splitKey(key string) []string {
	for i := 0; i < len(key); i++ {
		if key[i] == '/' {
			return []string{key[:i], key[i+1:]}
		}
	}
	return []string{key}
}

// handleConfigSync processes configuration sync messages received via gossip.
// The leader broadcasts config changes; followers apply them locally.
func (c *Cluster) handleConfigSync(payload ConfigSyncPayload) {
	c.logger.Debugf("Received config sync from leader %s (SHA=%s)", payload.NodeID, payload.ConfigSHA256)

	if c.configReloadCallback == nil {
		c.logger.Debugf("configReloadCallback not set, ignoring config sync")
		return
	}

	if err := c.configReloadCallback(payload.ClusterConfig); err != nil {
		c.logger.Warnf("Failed to apply config sync from leader %s: %v", payload.NodeID, err)
		return
	}
	c.logger.Infof("Config sync applied from leader %s (SHA=%s)", payload.NodeID, payload.ConfigSHA256)
}

// isLoopbackHost returns true if the seed node address refers to localhost.
func isLoopbackHost(seed string) bool {
	// Strip port if present
	host, _, err := net.SplitHostPort(seed)
	if err != nil {
		host = seed // no port, use whole string
	}
	// Check if it resolves to a loopback IP
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	// Also treat by-name localhost variants as loopback
	return host == "localhost" || host == "::1" || host == "127.0.0.1"
}

// Stats contains cluster statistics.
type Stats struct {
	NodeID        string
	ConsensusMode ConsensusMode
	NodeCount     int
	AliveCount    int
	IsHealthy     bool
	IsLeader      bool
	GossipStats   GossipStats       // Valid if consensus = SWIM
	RaftStats     raft.ClusterStats // Valid if consensus = Raft
}
