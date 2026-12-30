package upstream

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/util"
)

// Topology represents the network topology for routing decisions.
type Topology struct {
	// Region identifier (e.g., "us-east-1", "eu-west-1")
	Region string

	// Zone identifier within region (e.g., "a", "b", "c")
	Zone string

	// Weight for load balancing (0-100)
	Weight int
}

// LoadBalancer provides advanced load balancing with anycast and topology awareness.
type LoadBalancer struct {
	// Anycast groups indexed by anycast IP
	anycastGroups map[string]*AnycastGroup

	// Standalone upstream servers (non-anycast)
	servers []*Server

	// Topology information for this instance
	topology Topology

	// Load balancing strategy
	strategy Strategy

	// Query timeout
	timeout time.Duration

	// Health check configuration
	healthCheck     time.Duration
	failoverTimeout time.Duration

	// Connection pools
	udpPool map[string]*sync.Pool
	tcpPool map[string]*sync.Pool
	mu      sync.RWMutex

	// Health check control
	healthCheckCancel context.CancelFunc
	wg                sync.WaitGroup

	queryObserver

	// Metrics
	queriesTotal  uint64
	queriesFailed uint64
	failoverCount uint64

	// Circuit breaker state per server address
	circuitBreakers map[string]*circuitBreaker
	cbMu            sync.RWMutex
}

// circuitBreaker implements the circuit breaker pattern.
type circuitBreaker struct {
	mu           sync.Mutex
	state        cbState // closed, open, half-open
	failures     int
	failureLimit int
	resetTimeout time.Duration
	lastFailure  time.Time
	backoff      time.Duration
}

type cbState int

const (
	cbClosed cbState = iota
	cbOpen
	cbHalfOpen
)

// shouldAllow returns true if the circuit breaker allows the request.
func (cb *circuitBreaker) shouldAllow() bool {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	switch cb.state {
	case cbClosed:
		return true
	case cbOpen:
		// Check if reset timeout has passed
		if circuitBreakerResetReachedAt(cb.lastFailure, time.Now(), cb.resetTimeout) {
			cb.state = cbHalfOpen
			return true
		}
		return false
	case cbHalfOpen:
		return true
	default:
		return true
	}
}

func circuitBreakerResetReachedAt(lastFailure, now time.Time, resetTimeout time.Duration) bool {
	return !now.Before(lastFailure.Add(resetTimeout))
}

// recordSuccess resets the circuit breaker on successful request.
func (cb *circuitBreaker) recordSuccess() {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	cb.failures = 0
	cb.state = cbClosed
}

// recordFailure records a failed request and potentially trips the circuit.
func (cb *circuitBreaker) recordFailure() {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	cb.failures++
	cb.lastFailure = time.Now()

	if cb.failures >= cb.failureLimit {
		cb.state = cbOpen
	}
}

// getBackoff returns the exponential backoff duration for retries.
func (cb *circuitBreaker) getBackoff(attempt int) time.Duration {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	if attempt <= 0 {
		return 100 * time.Millisecond
	}
	backoff := 100 * time.Millisecond * time.Duration(1<<(attempt-1))
	if backoff > cb.backoff {
		return cb.backoff
	}
	return backoff
}

// getOrCreateCircuitBreaker returns or creates a circuit breaker for an address.
func (lb *LoadBalancer) getOrCreateCircuitBreaker(address string) *circuitBreaker {
	lb.cbMu.Lock()
	defer lb.cbMu.Unlock()

	if lb.circuitBreakers == nil {
		lb.circuitBreakers = make(map[string]*circuitBreaker)
	}

	if cb, ok := lb.circuitBreakers[address]; ok {
		return cb
	}

	cb := &circuitBreaker{
		state:        cbClosed,
		failureLimit: 5,
		resetTimeout: 30 * time.Second,
		backoff:      30 * time.Second,
	}
	lb.circuitBreakers[address] = cb
	return cb
}

// LoadBalancerConfig holds load balancer configuration.
type LoadBalancerConfig struct {
	// Anycast groups configuration
	AnycastGroups []AnycastGroupConfig

	// Standalone upstream servers
	Servers []string

	// Load balancing strategy
	Strategy string

	// Query timeout
	Timeout time.Duration

	// Health check interval
	HealthCheck time.Duration

	// Failover timeout
	FailoverTimeout time.Duration

	// Topology information
	Region string
	Zone   string
	Weight int
}

// AnycastGroupConfig holds configuration for an anycast group.
type AnycastGroupConfig struct {
	// Anycast IP address
	AnycastIP string

	// Backend servers in this group
	Backends []AnycastBackendConfig

	// Health check interval
	HealthCheck string
}

// AnycastBackendConfig holds configuration for an anycast backend.
type AnycastBackendConfig struct {
	// Physical IP address
	PhysicalIP string

	// Port (default: 53)
	Port int

	// Region identifier
	Region string

	// Zone identifier
	Zone string

	// Weight for load balancing (0-100)
	Weight int
}

// NewLoadBalancer creates a new load balancer.
func NewLoadBalancer(config LoadBalancerConfig) (*LoadBalancer, error) {
	if len(config.AnycastGroups) == 0 && len(config.Servers) == 0 {
		return nil, fmt.Errorf("no upstream servers or anycast groups configured")
	}

	lb := &LoadBalancer{
		anycastGroups:   make(map[string]*AnycastGroup),
		servers:         make([]*Server, 0),
		strategy:        StrategyFromString(config.Strategy),
		timeout:         config.Timeout,
		healthCheck:     config.HealthCheck,
		failoverTimeout: config.FailoverTimeout,
		udpPool:         make(map[string]*sync.Pool),
		tcpPool:         make(map[string]*sync.Pool),
		topology: Topology{
			Region: config.Region,
			Zone:   config.Zone,
			Weight: config.Weight,
		},
	}

	// Set defaults
	if lb.timeout <= 0 {
		lb.timeout = 5 * time.Second
	}
	if lb.healthCheck <= 0 {
		lb.healthCheck = 30 * time.Second
	}
	if lb.failoverTimeout <= 0 {
		lb.failoverTimeout = 5 * time.Second
	}

	// Initialize anycast groups
	for _, groupConfig := range config.AnycastGroups {
		groupHealthCheck := lb.healthCheck
		if groupConfig.HealthCheck != "" {
			parsed, err := time.ParseDuration(groupConfig.HealthCheck)
			if err != nil {
				return nil, fmt.Errorf("invalid health check duration for anycast group %s: %w", groupConfig.AnycastIP, err)
			}
			if parsed > 0 {
				groupHealthCheck = parsed
			}
		}
		group := NewAnycastGroup(groupConfig.AnycastIP, groupHealthCheck, lb.failoverTimeout)

		for _, backendConfig := range groupConfig.Backends {
			backend := &AnycastBackend{
				PhysicalIP: backendConfig.PhysicalIP,
				Port:       backendConfig.Port,
				Region:     backendConfig.Region,
				Zone:       backendConfig.Zone,
				Weight:     backendConfig.Weight,
			}
			if err := group.AddBackend(backend); err != nil {
				return nil, fmt.Errorf("failed to add backend to anycast group %s: %w", groupConfig.AnycastIP, err)
			}
		}

		lb.anycastGroups[groupConfig.AnycastIP] = group
	}

	// Initialize standalone servers
	for _, addr := range config.Servers {
		server := &Server{
			Address:     addr,
			Network:     "udp",
			Timeout:     lb.timeout,
			healthy:     true,
			HealthCheck: lb.healthCheck,
		}
		lb.servers = append(lb.servers, server)

		// Initialize connection pools
		lb.udpPool[addr] = &sync.Pool{
			New: func() interface{} {
				b := make([]byte, 4096)
				return &b
			},
		}
		lb.tcpPool[addr] = &sync.Pool{
			New: func() interface{} {
				b := make([]byte, 65535)
				return &b
			},
		}
	}

	// Start health check goroutine
	ctx, cancel := context.WithCancel(context.Background())
	lb.healthCheckCancel = cancel
	lb.wg.Add(1)
	go lb.healthCheckLoop(ctx, lb.healthCheck, func() { lb.checkTargets(true, lb.groupsCheckedEvery(true)) })
	// A group with its own interval is checked on its own ticker (F930).
	for _, group := range lb.groupsCheckedEvery(false) {
		lb.wg.Add(1)
		go lb.healthCheckLoop(ctx, group.HealthCheck, func() { lb.checkTargets(false, []*AnycastGroup{group}) })
	}

	return lb, nil
}

// Close shuts down the load balancer.
func (lb *LoadBalancer) Close() error {
	if lb.healthCheckCancel != nil {
		lb.healthCheckCancel()
		lb.wg.Wait()
	}
	return nil
}

func (lb *LoadBalancer) queryTimeout() time.Duration {
	if lb.timeout <= 0 {
		return 5 * time.Second
	}
	return lb.timeout
}

// Query forwards a DNS query using load balancing.
func (lb *LoadBalancer) Query(msg *protocol.Message) (*protocol.Message, error) {
	atomic.AddUint64(&lb.queriesTotal, 1)

	// Select target based on strategy
	target, err := lb.selectPromptTarget()
	if err != nil {
		atomic.AddUint64(&lb.queriesFailed, 1)
		return nil, err
	}

	// Try query with failover
	resp, err := lb.queryWithFailover(target, msg)
	if err != nil {
		atomic.AddUint64(&lb.queriesFailed, 1)
		return nil, err
	}

	return resp, nil
}

// QueryContext forwards a DNS query with context.
func (lb *LoadBalancer) QueryContext(ctx context.Context, msg *protocol.Message) (*protocol.Message, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	type result struct {
		resp *protocol.Message
		err  error
	}

	done := make(chan result, 1)
	// The goroutine may outlive this call when ctx is cancelled, so it works
	// on its own copy: the caller is free to Release msg once we return.
	query := msg.Copy()
	go func() {
		resp, err := lb.Query(query)
		query.Release()
		done <- result{resp, err}
	}()

	select {
	case <-ctx.Done():
		// Return promptly; release the late pooled response in the background.
		go drainQueryResult(done, func(r result) *protocol.Message { return r.resp })
		return nil, ctx.Err()
	case r := <-done:
		return r.resp, r.err
	}
}

// Target represents a query target (either anycast backend or standalone server).
type Target struct {
	// Type indicates if this is an anycast backend or standalone server
	Type string // "anycast" or "standalone"

	// Address to connect to
	Address string

	// For anycast backends
	AnycastIP  string
	PhysicalIP string
	Region     string
	Zone       string

	// Backend reference for anycast health tracking.
	// Populated by selectAnycastTarget so queryWithFailover can call
	// b.markSuccess(latency) and b.markFailure() — mirroring the
	// standalone server pattern (server.markSuccess/markFailure).
	Backend *AnycastBackend

	// Reference to original server (for standalone)
	Server *Server
}

// selectTarget selects a target based on the load balancing strategy.
func (lb *LoadBalancer) selectTarget() (*Target, error) {
	return lb.selectTargetExcluding()
}

// selectTargetExcluding selects a target at none of the excluded addresses.
// Failover uses it: a target that just failed stays "healthy"
// until its third consecutive failure, so a plain re-selection can pick it
// again and leave a working server unused.
func (lb *LoadBalancer) selectTargetExcluding(exclude ...string) (*Target, error) {
	lb.mu.RLock()
	defer lb.mu.RUnlock()

	// Check if we have anycast groups
	if len(lb.anycastGroups) > 0 {
		target, err := lb.selectAnycastTargetExcluding(exclude...)
		if err == nil && target.Backend != nil && target.Backend.IsHealthy() {
			return target, nil
		}
		// No healthy anycast backend (or none besides the one that just
		// failed): the standalone servers configured next to the groups are
		// the fallback, ahead of an unhealthy anycast backend.
		if len(lb.servers) > 0 {
			if standalone, serr := lb.selectStandaloneTargetExcluding(exclude...); serr == nil &&
				(err != nil || standalone.Server.IsHealthy()) {
				return standalone, nil
			}
		}
		return target, err
	}

	// Fall back to standalone servers
	return lb.selectStandaloneTargetExcluding(exclude...)
}

// selectAnycastTarget selects a target from anycast groups.
func (lb *LoadBalancer) selectAnycastTarget() (*Target, error) {
	return lb.selectAnycastTargetExcluding()
}

// selectAnycastTargetExcluding is selectAnycastTarget skipping the backends
// at the excluded addresses.
func (lb *LoadBalancer) selectAnycastTargetExcluding(exclude ...string) (*Target, error) {
	// Take the first group that offers a healthy backend. The exclusion is
	// applied per group: a group whose only healthy backend is excluded must
	// not hide a healthy backend in another group (F922).
	var selectedGroup *AnycastGroup
	var backend *AnycastBackend

	for _, group := range lb.anycastGroups {
		if group == nil {
			continue
		}
		candidate := group.selectBackendExcluding(lb.topology.Region, lb.topology.Zone, exclude...)
		if candidate == nil {
			continue
		}
		healthy := candidate.IsHealthy()
		if backend == nil || healthy {
			selectedGroup, backend = group, candidate
		}
		if healthy {
			break
		}
	}

	if backend == nil {
		return nil, fmt.Errorf("no anycast backends available")
	}

	return &Target{
		Type:       "anycast",
		Address:    backend.Address(),
		AnycastIP:  selectedGroup.AnycastIP,
		PhysicalIP: backend.PhysicalIP,
		Region:     backend.Region,
		Zone:       backend.Zone,
		Backend:    backend, // populate so queryWithFailover can call b.markSuccess/markFailure
	}, nil
}

// selectStandaloneTarget selects a target from standalone servers.
func (lb *LoadBalancer) selectStandaloneTarget() (*Target, error) {
	return lb.selectStandaloneTargetExcluding()
}

// selectStandaloneTargetExcluding is selectStandaloneTarget skipping the
// servers at the excluded addresses.
func (lb *LoadBalancer) selectStandaloneTargetExcluding(exclude ...string) (*Target, error) {
	if len(lb.servers) == 0 {
		return nil, fmt.Errorf("no upstream servers available")
	}

	// The selectors read only lb.servers, so a view over the remaining
	// servers applies the strategy without the excluded one.
	view := lb
	if len(exclude) > 0 {
		remaining := make([]*Server, 0, len(lb.servers))
		for _, s := range lb.servers {
			if s != nil && !slices.Contains(exclude, s.Address) {
				remaining = append(remaining, s)
			}
		}
		if len(remaining) == 0 {
			return nil, fmt.Errorf("no upstream servers available besides %s", strings.Join(exclude, ", "))
		}
		if len(remaining) == 1 {
			// Not through the selectors: they would advance the rotation, and
			// of two servers the next query would get the failed one again.
			return &Target{Type: "standalone", Address: remaining[0].Address, Server: remaining[0]}, nil
		}
		view = &LoadBalancer{servers: remaining}
	}

	var selected *Server

	switch lb.strategy {
	case RoundRobin:
		selected = view.selectRoundRobin()
	case Fastest:
		selected = view.selectFastest()
	default:
		selected = view.selectRandom()
	}

	if selected == nil {
		return nil, fmt.Errorf("no healthy upstream servers available")
	}

	return &Target{
		Type:    "standalone",
		Address: selected.Address,
		Server:  selected,
	}, nil
}

// selectRandom selects a random healthy server.
func (lb *LoadBalancer) selectRandom() *Server {
	var healthy []*Server
	for _, s := range lb.servers {
		if s != nil && s.IsHealthy() {
			healthy = append(healthy, s)
		}
	}

	if len(healthy) == 0 {
		return firstServer(lb.servers, 0)
	}

	// Modulo in uint32 space: int(time.Now().UnixNano()) truncates negative
	// on 32-bit platforms and would index out of range.
	idx := int(atomic.AddUint32(&roundRobinIndex, 1) % uint32(len(healthy)))
	return healthy[idx]
}

// selectRoundRobin selects the next server in round-robin order.
func (lb *LoadBalancer) selectRoundRobin() *Server {
	servers := lb.servers
	if len(servers) == 0 {
		return nil
	}

	// Try to find a healthy server
	startIdx := int(atomic.AddUint32(&roundRobinIndex, 1) % uint32(len(servers)))
	for i := 0; i < len(servers); i++ {
		idx := (startIdx + i) % len(servers)
		server := servers[idx]
		if server != nil && server.IsHealthy() {
			return server
		}
	}

	// Fallback to starting position
	return firstServer(servers, startIdx)
}

// selectFastest selects the server with the lowest latency.
//
// Servers are constructed with latency=0; the first real
// measurement arrives later from a successful query. A naive
// "min latency" comparison would treat 0 as the best possible
// value and steer every query to an un-measured server until
// its first measurement landed. Same root cause as the fix in
// Client.selectFastest. Skip latency<=0 (un-measured) from the
// main pick; fall back to any healthy server if no measured
// server is healthy yet.
func (lb *LoadBalancer) selectFastest() *Server {
	var fastest *Server
	var lowestLatency time.Duration = -1

	for _, s := range lb.servers {
		if s == nil || !s.IsHealthy() {
			continue
		}

		s.mu.RLock()
		latency := s.latency
		s.mu.RUnlock()

		// Un-measured: cannot honestly compete on speed yet.
		if latency <= 0 {
			continue
		}

		if lowestLatency < 0 || latency < lowestLatency {
			lowestLatency = latency
			fastest = s
		}
	}

	if fastest != nil {
		return fastest
	}

	// No measured-healthy server — fall back to any healthy server
	// so cold-start queries still get answered.
	for _, s := range lb.servers {
		if s != nil && s.IsHealthy() {
			return s
		}
	}

	return firstServer(lb.servers, 0)
}

func firstServer(servers []*Server, start int) *Server {
	if len(servers) == 0 {
		return nil
	}
	if start < 0 || start >= len(servers) {
		start = 0
	}
	for i := 0; i < len(servers); i++ {
		idx := (start + i) % len(servers)
		if servers[idx] != nil {
			return servers[idx]
		}
	}
	return nil
}

// queryWithFailover performs a query with automatic failover.
//
// It deliberately does NOT touch lb.queriesFailed. The failed-query counter is
// owned by Query, its only production caller, which counts once per failed
// public call — the same convention (*Client).Query uses (client.go:264,278).
// Counting failures here as well double-counted every one of them, because each
// error below propagates straight back into Query.
func (lb *LoadBalancer) queryWithFailover(target *Target, msg *protocol.Message) (*protocol.Message, error) {
	return queryWithHedge(msg, hedgeDelay(lb.queryTimeout()),
		func(m *protocol.Message) (*protocol.Message, error) { return lb.queryTarget(target, m) },
		func(m *protocol.Message, firstErr error) (*protocol.Message, error, bool) {
			return lb.queryAnother(target, m, firstErr)
		})
}

// queryAnother asks a target other than first, passing over those whose
// circuit breaker is open: another one may still answer (F921). There is no
// blocking sleep here: the breaker keeps a failing server from being hammered.
// asked is false if there was no target to ask.
//
// Without firstErr, first is only late. Then just its healthy equals are
// asked: the standalone servers are the fallback of the anycast groups and may
// be public servers behind internal ones.
func (lb *LoadBalancer) queryAnother(first *Target, msg *protocol.Message, firstErr error) (resp *protocol.Message, err error, asked bool) {
	if firstErr != nil {
		atomic.AddUint64(&lb.failoverCount, 1)
	}
	tried := []string{first.Address}
	for {
		target, selectErr := lb.selectPromptTarget(tried...)
		if selectErr != nil || slices.Contains(tried, target.Address) ||
			firstErr == nil && (target.Type != first.Type || !target.isHealthy()) {
			if firstErr == nil {
				return nil, nil, false
			}
			return nil, fmt.Errorf("query failed and no failover available: %w", firstErr), true
		}
		resp, err := lb.queryTarget(target, msg)
		if errors.Is(err, errCircuitOpen) {
			tried = append(tried, target.Address)
			continue
		}
		if firstErr == nil {
			atomic.AddUint64(&lb.failoverCount, 1)
		}
		if err != nil {
			return nil, fmt.Errorf("query failed on primary and failover: %w", err), true
		}
		return resp, nil, true
	}
}

// selectPromptTarget is selectTargetExcluding, but passes over targets that
// are late while an equal, healthy one is not.
func (lb *LoadBalancer) selectPromptTarget(exclude ...string) (*Target, error) {
	target, err := lb.selectTargetExcluding(exclude...)
	if err != nil || !target.isLate() {
		return target, err
	}
	skip := slices.Clone(exclude)
	for other := target; other.isLate(); {
		skip = append(skip, other.Address)
		other, err = lb.selectTargetExcluding(skip...)
		if err != nil || slices.Contains(skip, other.Address) || other.Type != target.Type || !other.isHealthy() {
			return target, nil
		}
		if !other.isLate() {
			return other, nil
		}
	}
	return target, nil
}

func (t *Target) late() *lateCount {
	switch {
	case t.Backend != nil:
		return &t.Backend.late
	case t.Server != nil:
		return &t.Server.late
	}
	return nil
}

func (t *Target) isLate() bool {
	l := t.late()
	return l != nil && l.isLate()
}

func (t *Target) isHealthy() bool {
	if t.Backend != nil {
		return t.Backend.IsHealthy()
	}
	return t.Server != nil && t.Server.IsHealthy()
}

// errCircuitOpen reports that a target was not asked because its circuit
// breaker is open.
var errCircuitOpen = errors.New("circuit breaker open")

// queryTarget sends the query to one target, UDP first and then TCP,
// and records the outcome in its circuit breaker and health state. With the
// breaker open nothing is sent and nothing is recorded.
func (lb *LoadBalancer) queryTarget(target *Target, msg *protocol.Message) (*protocol.Message, error) {
	cb := lb.getOrCreateCircuitBreaker(target.Address)
	if !cb.shouldAllow() {
		return nil, fmt.Errorf("%w for %s", errCircuitOpen, target.Address)
	}
	lb.observeQuery(target.Address)
	if late := target.late(); late != nil {
		defer late.watch(hedgeDelay(lb.queryTimeout()))()
	}

	// Try UDP first
	resp, err := lb.queryUDP(target.Address, msg)
	if err != nil {
		if resp != nil {
			resp.Release()
		}
		// If UDP fails or truncates, try TCP
		util.Warnf("loadbalancer UDP query failed for %s: %v, trying TCP", target.Address, err)
		resp, err = lb.queryTCP(target.Address, msg)
	}
	if err == nil {
		cb.recordSuccess()
		// Drive anycast backend health state machine from real traffic,
		// mirroring the standalone server pattern. Without this, the anycast
		// health machine is only driven by checkHealth() and real client queries
		// contribute nothing — a backend can stay unhealthy indefinitely.
		if target.Type == "anycast" && target.Backend != nil {
			target.Backend.markSuccess(0) // query path doesn't measure latency
		}
		return resp, nil
	}

	cb.recordFailure()
	if target.Type == "standalone" && target.Server != nil {
		target.Server.markFailure()
	}
	// Mark anycast backend as failed, mirroring the standalone server pattern.
	if target.Type == "anycast" && target.Backend != nil {
		target.Backend.markFailure()
	}
	return nil, err
}

// queryUDP sends a query via UDP.
func (lb *LoadBalancer) queryUDP(address string, msg *protocol.Message) (*protocol.Message, error) {
	lb.mu.RLock()
	pool := lb.udpPool[address]
	lb.mu.RUnlock()

	if pool == nil {
		// Create pool dynamically for anycast backends
		lb.mu.Lock()
		pool = lb.udpPool[address]
		if pool == nil {
			pool = &sync.Pool{
				New: func() interface{} {
					return make([]byte, 4096)
				},
			}
			lb.udpPool[address] = pool
		}
		lb.mu.Unlock()
	}

	var buf []byte
	if pooled := pool.Get(); pooled != nil {
		switch p := pooled.(type) {
		case []byte:
			buf = p
		case *[]byte:
			if p != nil {
				buf = *p
			}
		}
	}
	if buf == nil {
		buf = make([]byte, 4096)
	}
	defer func() {
		// Reset buffer before returning to pool to prevent stale data aliasing
		for i := range buf {
			buf[i] = 0
		}
		pool.Put(&buf)
	}()

	n, err := msg.Pack(buf)
	if err != nil {
		return nil, fmt.Errorf("pack message: %w", err)
	}
	packed := buf[:n]

	timeout := lb.queryTimeout()
	conn, err := net.DialTimeout("udp", address, timeout)
	if err != nil {
		return nil, fmt.Errorf("dial udp: %w", err)
	}
	defer conn.Close()

	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, fmt.Errorf("set deadline: %w", err)
	}

	start := time.Now()
	if err := writePacket(conn, packed); err != nil {
		return nil, fmt.Errorf("send query: %w", err)
	}

	n, err = conn.Read(buf)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}

	latency := time.Since(start)

	resp, err := protocol.UnpackMessage(buf[:n])
	if err != nil {
		return nil, fmt.Errorf("unpack response: %w", err)
	}

	// Reject responses whose transaction ID doesn't match — stale or spoofed
	// responses must not be returned as the current answer. This is the same
	// guard already present in (*Client).queryUDP/queryTCP
	// (fix for memory 01M1PHJT9DRKY835ZPZEV7R6N0).
	if responseID := resp.Header.ID; responseID != msg.Header.ID {
		resp.Release()
		return nil, fmt.Errorf("response ID mismatch: got %d, want %d", responseID, msg.Header.ID)
	}
	// A reply must have QR=1 (RFC 1035 §4.1.1): a reflected query with the
	// same ID and question was accepted as the answer (F650).
	if !resp.Header.Flags.QR {
		resp.Release()
		return nil, fmt.Errorf("response QR bit not set")
	}
	// The question must match too, as in the Client paths (F93): a reply to
	// another question with the right ID was accepted (F651).
	if !responseMatchesQuestion(msg, resp) {
		resp.Release()
		return nil, fmt.Errorf("response question mismatch")
	}

	// Update latency for the target if it's a standalone server
	for _, s := range lb.servers {
		if s.Address == address {
			s.markSuccess(latency)
			break
		}
	}

	if resp.Header.Flags.TC {
		return resp, fmt.Errorf("response truncated")
	}

	return resp, nil
}

// queryTCP sends a query via TCP.
func (lb *LoadBalancer) queryTCP(address string, msg *protocol.Message) (*protocol.Message, error) {
	lb.mu.RLock()
	pool := lb.tcpPool[address]
	lb.mu.RUnlock()

	if pool == nil {
		lb.mu.Lock()
		pool = lb.tcpPool[address]
		if pool == nil {
			pool = &sync.Pool{
				New: func() interface{} {
					return make([]byte, 65535)
				},
			}
			lb.tcpPool[address] = pool
		}
		lb.mu.Unlock()
	}

	var buf []byte
	if pooled := pool.Get(); pooled != nil {
		switch p := pooled.(type) {
		case []byte:
			buf = p
		case *[]byte:
			if p != nil {
				buf = *p
			}
		}
	}
	if buf == nil {
		buf = make([]byte, 65535)
	}
	defer func() {
		// Reset buffer before returning to pool to prevent stale data aliasing
		for i := range buf {
			buf[i] = 0
		}
		pool.Put(&buf)
	}()

	n, err := msg.Pack(buf)
	if err != nil {
		return nil, fmt.Errorf("pack message: %w", err)
	}
	packed := buf[:n]

	timeout := lb.queryTimeout()
	conn, err := net.DialTimeout("tcp", address, timeout)
	if err != nil {
		return nil, fmt.Errorf("dial tcp: %w", err)
	}
	defer conn.Close()

	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, fmt.Errorf("set deadline: %w", err)
	}

	if len(packed) > 65535 {
		return nil, fmt.Errorf("message too large for TCP: %d bytes", len(packed))
	}
	length := uint16(len(packed))
	lengthBuf := []byte{byte(length >> 8), byte(length)}
	if err := util.WriteFull(conn, lengthBuf); err != nil {
		return nil, fmt.Errorf("send length: %w", err)
	}

	start := time.Now()
	if err := util.WriteFull(conn, packed); err != nil {
		return nil, fmt.Errorf("send query: %w", err)
	}

	lengthBuf = make([]byte, 2)
	if _, err := io.ReadFull(conn, lengthBuf); err != nil {
		return nil, fmt.Errorf("read length: %w", err)
	}
	respLen := uint16(lengthBuf[0])<<8 | uint16(lengthBuf[1])

	if int(respLen) > len(buf) {
		buf = make([]byte, respLen)
	}

	_, err = io.ReadFull(conn, buf[:respLen])
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}

	latency := time.Since(start)

	resp, err := protocol.UnpackMessage(buf[:respLen])
	if err != nil {
		resp.Release()
		return nil, fmt.Errorf("unpack response: %w", err)
	}

	// Reject responses whose transaction ID doesn't match — stale or spoofed
	// responses must not be returned as the current answer. This is the same
	// guard already present in (*Client).queryUDP and (*Client).queryTCP
	// (fix for memory 01M1PHJT9DRKY835ZPZEV7R6N0).
	if responseID := resp.Header.ID; responseID != msg.Header.ID {
		resp.Release()
		return nil, fmt.Errorf("response ID mismatch: got %d, want %d", responseID, msg.Header.ID)
	}
	// A reply must have QR=1 (RFC 1035 §4.1.1): a reflected query with the
	// same ID and question was accepted as the answer (F650).
	if !resp.Header.Flags.QR {
		resp.Release()
		return nil, fmt.Errorf("response QR bit not set")
	}
	// The question must match too, as in the Client paths (F93): a reply to
	// another question with the right ID was accepted (F651).
	if !responseMatchesQuestion(msg, resp) {
		resp.Release()
		return nil, fmt.Errorf("response question mismatch")
	}

	// Update latency for the target
	for _, s := range lb.servers {
		if s.Address == address {
			s.markSuccess(latency)
			break
		}
	}

	return resp, nil
}

// groupsCheckedEvery returns the anycast groups checked at the global health
// check interval, or those with an interval of their own.
func (lb *LoadBalancer) groupsCheckedEvery(global bool) []*AnycastGroup {
	var groups []*AnycastGroup
	for _, group := range lb.anycastGroups {
		if group != nil && (group.HealthCheck == lb.healthCheck) == global {
			groups = append(groups, group)
		}
	}
	return groups
}

// healthCheckLoop runs check every interval until ctx is done.
func (lb *LoadBalancer) healthCheckLoop(ctx context.Context, interval time.Duration, check func()) {
	defer lb.wg.Done()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !runUntilDone(ctx, check) {
				return
			}
		}
	}
}

// checkHealth performs health checks on all servers and anycast backends.
func (lb *LoadBalancer) checkHealth() {
	lb.checkTargets(true, append(lb.groupsCheckedEvery(true), lb.groupsCheckedEvery(false)...))
}

// checkTargets performs health checks on the given groups' backends and, when
// standalone is set, on the standalone servers. It returns when all are done.
// Each per-probe goroutine builds its own Message with a fresh
// RandomTXID() — see the matching fix on Client.checkHealth for the
// rationale (predictable IDs across all probes make every health
// response trivially spoofable for any in-path attacker that saw one).
func (lb *LoadBalancer) checkTargets(standalone bool, groups []*AnycastGroup) {
	rootQuestion := &protocol.Question{
		Name:   protocol.NewName([]string{}, true),
		QType:  protocol.TypeNS,
		QClass: protocol.ClassIN,
	}
	newQuery := func() *protocol.Message {
		return &protocol.Message{
			Header: protocol.Header{
				ID:      RandomTXID(),
				Flags:   protocol.Flags{RD: true},
				QDCount: 1,
			},
			Questions: []*protocol.Question{rootQuestion},
		}
	}

	// Check standalone servers — snapshot under lock
	var servers []*Server
	if standalone {
		lb.mu.RLock()
		servers = append(servers, lb.servers...)
		lb.mu.RUnlock()
	}

	var healthWg sync.WaitGroup

	for _, server := range servers {
		if server == nil {
			continue
		}
		healthWg.Add(1)
		go func(s *Server) {
			defer healthWg.Done()
			query := newQuery()
			resp, err := lb.queryUDP(s.Address, query)
			if resp != nil {
				defer resp.Release()
			}
			if err != nil {
				util.Warnf("health check UDP failed for %s: %v, trying TCP", s.Address, err)
				resp, tcpErr := lb.queryTCP(s.Address, query)
				if resp != nil {
					defer resp.Release()
				}
				if tcpErr != nil {
					util.Debugf("health check TCP failed for %s: %v", s.Address, tcpErr)
					s.markFailure()
				}
				// else: TCP succeeded — backend is healthy (no markSuccess needed;
				// markSuccess is called implicitly by the successful queryUDP return).
				err = nil // clear UDP error; TCP succeeded so backend is healthy
			}
			// queryUDP marks success on a successful response; nothing to do here.
		}(server)
	}

	// Check anycast backends
	for _, group := range groups {
		group.mu.RLock()
		backends := make([]*AnycastBackend, len(group.Backends))
		copy(backends, group.Backends)
		group.mu.RUnlock()

		for _, backend := range backends {
			if backend == nil {
				continue
			}
			healthWg.Add(1)
			go func(b *AnycastBackend) {
				defer healthWg.Done()
				query := newQuery()
				resp, err := lb.queryUDP(b.Address(), query)
				if resp != nil {
					defer resp.Release()
				}
				if err != nil {
					util.Warnf("health check UDP failed for anycast %s: %v, trying TCP", b.Address(), err)
					resp, err = lb.queryTCP(b.Address(), query)
					if resp != nil {
						defer resp.Release()
					}
				}
				if err != nil {
					b.markFailure()
				} else {
					b.markSuccess(0)
				}
			}(backend)
		}
	}

	healthWg.Wait()
}

// Stats returns load balancer statistics.
func (lb *LoadBalancer) Stats() (queries, failed, failovers uint64) {
	return atomic.LoadUint64(&lb.queriesTotal),
		atomic.LoadUint64(&lb.queriesFailed),
		atomic.LoadUint64(&lb.failoverCount)
}

// IsHealthy returns true if at least one server or anycast backend is healthy.
func (lb *LoadBalancer) IsHealthy() bool {
	lb.mu.RLock()
	defer lb.mu.RUnlock()

	for _, s := range lb.servers {
		if s != nil && s.IsHealthy() {
			return true
		}
	}
	for _, group := range lb.anycastGroups {
		if group == nil {
			continue
		}
		group.mu.RLock()
		for _, b := range group.Backends {
			if b != nil && b.IsHealthy() {
				group.mu.RUnlock()
				return true
			}
		}
		group.mu.RUnlock()
	}
	return false
}

// GetAnycastGroups returns all anycast groups.
func (lb *LoadBalancer) GetAnycastGroups() map[string]*AnycastGroup {
	lb.mu.RLock()
	defer lb.mu.RUnlock()

	result := make(map[string]*AnycastGroup)
	for k, v := range lb.anycastGroups {
		result[k] = v.snapshot()
	}
	return result
}

// GetTopology returns the current topology configuration.
func (lb *LoadBalancer) GetTopology() Topology {
	return lb.topology
}
