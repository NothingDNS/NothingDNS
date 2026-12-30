package metrics

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/util"
)

// MetricsCollector collects and exposes Prometheus-format metrics.
type MetricsCollector struct {
	mu          sync.RWMutex
	lifecycleMu sync.Mutex
	config      Config
	server      *http.Server
	wg          sync.WaitGroup
	ctx         context.Context
	cancel      context.CancelFunc

	// Query metrics
	queriesTotal   map[string]*uint64 // by query type
	responsesTotal map[uint8]*uint64  // by rcode

	// Cache metrics
	cacheHits   uint64
	cacheMisses uint64

	// Blocklist metrics
	blocklistBlocks uint64

	// Rate limit metrics
	rateLimited uint64

	// Upstream metrics
	upstreamQueries map[string]*uint64 // by server

	// Cluster metrics
	clusterNodeCount  uint64
	clusterAliveCount uint64
	clusterHealthy    uint32 // 0 or 1
	clusterGossipSent uint64
	clusterGossipRecv uint64

	// Server metrics
	startTime time.Time

	// Transport stats (set periodically from UDP/TCP servers)
	udpPacketsRecv uint64
	udpPacketsSent uint64
	udpErrors      uint64
	tcpConnAccept  uint64
	tcpConnClosed  uint64
	tcpMsgRecv     uint64
	tcpErrors      uint64

	// Number of zones with a change that a restart would lose; may be nil.
	unsavedZones func() int

	// Latency histograms
	latencyMu    sync.RWMutex
	latencyHists map[string]*latencyHistogram // by query type

	// Metrics history ring buffer (snapshots every minute, last 60 minutes)
	historyMu          sync.RWMutex
	historyIndex       int
	historyCount       int
	historySize        int
	historyTimestamps  []int64
	historyQueries     []uint64
	historyCacheHits   []uint64
	historyCacheMisses []uint64
	historyUpstreamMs  []int64 // average query latency in ms per minute

	// Latency totals at the previous snapshot, to average each minute alone.
	historyLatencyNs    uint64
	historyLatencyCount uint64
}

// latencyHistogram implements a fixed-bucket histogram without external dependencies.
type latencyHistogram struct {
	bucketCounts [numLatencyBuckets]uint64
	totalCount   uint64
	sumNs        uint64
}

const numLatencyBuckets = 9

var latencyBounds = [numLatencyBuckets]time.Duration{
	1 * time.Millisecond,
	5 * time.Millisecond,
	10 * time.Millisecond,
	25 * time.Millisecond,
	50 * time.Millisecond,
	100 * time.Millisecond,
	250 * time.Millisecond,
	500 * time.Millisecond,
	1000 * time.Millisecond,
}

var latencyLabels = [numLatencyBuckets]string{
	"0.001", "0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1.0",
}

// Config holds metrics configuration.
type Config struct {
	Enabled bool
	Bind    string
	Path    string
	// AuthToken, when non-empty, requires an `Authorization: Bearer <token>`
	// header on every /metrics and /health request. Previously the comment
	// here claimed "?token=" query-param auth — which the code never
	// implemented — so operators configuring AuthToken and then scraping
	// with the documented form got back nothing but 401s. The actual
	// scrape config must use Prometheus's standard `bearer_token` directive
	// (or equivalent) to send the header.
	AuthToken string
}

// IsLoopbackBind reports whether a listen address only accepts loopback
// connections (127.0.0.0/8, ::1 or "localhost"). Wildcard and empty hosts
// are not loopback.
func IsLoopbackBind(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		host = strings.TrimSpace(addr)
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// New creates a new metrics collector.
func New(cfg Config) *MetricsCollector {
	if cfg.Path == "" {
		cfg.Path = "/metrics"
	}

	return &MetricsCollector{
		config:             cfg,
		queriesTotal:       make(map[string]*uint64),
		responsesTotal:     make(map[uint8]*uint64),
		upstreamQueries:    make(map[string]*uint64),
		latencyHists:       make(map[string]*latencyHistogram),
		startTime:          time.Now(),
		historySize:        60, // 60 minutes of history
		historyTimestamps:  make([]int64, 60),
		historyQueries:     make([]uint64, 60),
		historyCacheHits:   make([]uint64, 60),
		historyCacheMisses: make([]uint64, 60),
		historyUpstreamMs:  make([]int64, 60),
	}
}

// Start starts the metrics HTTP server.
func (m *MetricsCollector) Start() error {
	if !m.config.Enabled {
		return nil
	}
	if !strings.HasPrefix(m.config.Path, "/") {
		return fmt.Errorf("metrics path %q must start with /", m.config.Path)
	}
	if m.config.Path == "/health" {
		return fmt.Errorf("metrics path %q conflicts with the health endpoint", m.config.Path)
	}

	// SECURITY: Refuse to serve metrics unauthenticated on a reachable
	// address. Without auth_token the endpoint may only bind to loopback,
	// where a local scraper (or an SSH tunnel) is the only client.
	if m.config.AuthToken == "" && !IsLoopbackBind(m.config.Bind) {
		return fmt.Errorf("metrics enabled on %q but auth_token not configured: "+
			"refusing to serve sensitive operational metrics without authentication; "+
			"set metrics.auth_token in config or bind metrics to localhost only (e.g. 127.0.0.1:9153)", m.config.Bind)
	}

	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	if m.server != nil {
		return nil
	}

	mux := http.NewServeMux()

	metricsHandler := m.requireMetricsAuth(m.handleMetrics)
	healthHandler := m.requireMetricsAuth(m.handleHealth)
	mux.HandleFunc(m.config.Path, metricsHandler)
	mux.HandleFunc("/health", healthHandler)

	ctx, cancel := context.WithCancel(context.Background())
	srv := &http.Server{
		Addr:              m.config.Bind,
		Handler:           mux,
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 15,
	}

	ln, err := net.Listen("tcp", m.config.Bind)
	if err != nil {
		cancel()
		return fmt.Errorf("listen metrics %s: %w", m.config.Bind, err)
	}

	m.mu.Lock()
	m.server = srv
	m.ctx = ctx
	m.cancel = cancel
	m.mu.Unlock()

	m.wg.Add(1)
	go func(srv *http.Server) {
		defer m.wg.Done()
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			util.Warnf("metrics server error: %v", err)
		}
	}(srv)

	// Start metrics history snapshot goroutine
	m.wg.Add(1)
	go m.historyLoop(ctx)

	return nil
}

// historyLoop snapshots metrics every minute into a ring buffer.
func (m *MetricsCollector) historyLoop(ctx context.Context) {
	defer m.wg.Done()
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.recordHistorySnapshot()
		}
	}
}

// recordHistorySnapshot records a single metrics snapshot.
func (m *MetricsCollector) recordHistorySnapshot() {
	m.historyMu.Lock()
	defer m.historyMu.Unlock()

	idx := m.historyIndex % m.historySize

	var totalQueries uint64
	m.mu.RLock()
	for _, v := range m.queriesTotal {
		totalQueries += atomic.LoadUint64(v)
	}
	m.mu.RUnlock()

	m.historyTimestamps[idx] = time.Now().Unix()
	m.historyQueries[idx] = totalQueries
	m.historyCacheHits[idx] = atomic.LoadUint64(&m.cacheHits)
	m.historyCacheMisses[idx] = atomic.LoadUint64(&m.cacheMisses)

	// Average latency of the queries answered since the previous snapshot. The
	// histograms are cumulative: their overall mean barely moves on a server
	// that has been up for a while (F927).
	m.latencyMu.RLock()
	var totalLatency uint64
	var totalCount uint64
	for _, h := range m.latencyHists {
		totalLatency += atomic.LoadUint64(&h.sumNs)
		totalCount += atomic.LoadUint64(&h.totalCount)
	}
	m.latencyMu.RUnlock()

	m.historyUpstreamMs[idx] = 0
	if n := totalCount - m.historyLatencyCount; n > 0 {
		m.historyUpstreamMs[idx] = int64((totalLatency - m.historyLatencyNs) / n / 1e6)
	}
	m.historyLatencyNs, m.historyLatencyCount = totalLatency, totalCount

	m.historyIndex++
	if m.historyCount < m.historySize {
		m.historyCount++
	}
}

// Stop stops the metrics HTTP server.
func (m *MetricsCollector) Stop() error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()

	m.mu.Lock()
	srv := m.server
	cancelFunc := m.cancel
	if srv == nil {
		m.mu.Unlock()
		return nil
	}
	m.server = nil
	m.ctx = nil
	m.cancel = nil
	m.mu.Unlock()

	if cancelFunc != nil {
		cancelFunc()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	err := srv.Shutdown(ctx)
	m.wg.Wait()
	return err
}

// qtypeToLabel returns the qtype string for use as a Prometheus label value.
// Unknown QTYPEs (those absent from protocol.StringToType) are normalized to
// "OTHER" to bound label cardinality: without this, a hostile client could
// flood distinct QTYPE strings and exhaust the Prometheus TSDB's cardinality
// budget.
func qtypeToLabel(qtype string) string {
	qtype = strings.ToUpper(qtype)
	if _, ok := protocol.StringToType[qtype]; ok {
		return qtype
	}
	return "OTHER"
}

// RecordQuery records a DNS query.
func (m *MetricsCollector) RecordQuery(qtype string) {
	if !m.config.Enabled {
		return
	}

	label := qtypeToLabel(qtype)

	m.mu.RLock()
	counter, exists := m.queriesTotal[label]
	m.mu.RUnlock()

	if !exists {
		m.mu.Lock()
		if m.queriesTotal[label] == nil {
			var newCounter uint64
			m.queriesTotal[label] = &newCounter
		}
		counter = m.queriesTotal[label]
		m.mu.Unlock()
	}

	atomic.AddUint64(counter, 1)
}

// RecordResponse records a DNS response.
func (m *MetricsCollector) RecordResponse(rcode uint8) {
	if !m.config.Enabled {
		return
	}

	m.mu.RLock()
	counter, exists := m.responsesTotal[rcode]
	m.mu.RUnlock()

	if !exists {
		m.mu.Lock()
		if m.responsesTotal[rcode] == nil {
			var newCounter uint64
			m.responsesTotal[rcode] = &newCounter
		}
		counter = m.responsesTotal[rcode]
		m.mu.Unlock()
	}

	atomic.AddUint64(counter, 1)
}

// RecordCacheHit records a cache hit.
func (m *MetricsCollector) RecordCacheHit() {
	if !m.config.Enabled {
		return
	}
	atomic.AddUint64(&m.cacheHits, 1)
}

// RecordCacheMiss records a cache miss.
func (m *MetricsCollector) RecordCacheMiss() {
	if !m.config.Enabled {
		return
	}
	atomic.AddUint64(&m.cacheMisses, 1)
}

// RecordBlocklistBlock records a blocked query.
func (m *MetricsCollector) RecordBlocklistBlock() {
	if !m.config.Enabled {
		return
	}
	atomic.AddUint64(&m.blocklistBlocks, 1)
}

// RecordRateLimited records a rate-limited query.
func (m *MetricsCollector) RecordRateLimited() {
	if !m.config.Enabled {
		return
	}
	atomic.AddUint64(&m.rateLimited, 1)
}

// RecordQueryLatency records query processing latency.
func (m *MetricsCollector) RecordQueryLatency(qtype string, duration time.Duration) {
	if !m.config.Enabled {
		return
	}

	label := qtypeToLabel(qtype)

	m.latencyMu.Lock()
	h, ok := m.latencyHists[label]
	if !ok {
		h = &latencyHistogram{}
		m.latencyHists[label] = h
	}
	m.latencyMu.Unlock()

	duration = max(duration, 0)
	ns := duration.Nanoseconds()
	atomic.AddUint64(&h.totalCount, 1)
	atomic.AddUint64(&h.sumNs, uint64(ns))

	// Find and increment the appropriate bucket
	for i, bound := range latencyBounds {
		if duration <= bound {
			atomic.AddUint64(&h.bucketCounts[i], 1)
			return
		}
	}
	// Falls into implicit +Inf bucket (no explicit counter needed)
}

// SetUnsavedZones sets the function that counts the zones with a change that
// could not be saved. It is called on every scrape. Set it before Start.
func (m *MetricsCollector) SetUnsavedZones(count func() int) {
	m.unsavedZones = count
}

// SetClusterMetrics sets cluster-related metrics.
func (m *MetricsCollector) SetClusterMetrics(nodeCount, aliveCount int, healthy bool, gossipSent, gossipRecv uint64) {
	if !m.config.Enabled {
		return
	}
	atomic.StoreUint64(&m.clusterNodeCount, uint64(nodeCount))
	atomic.StoreUint64(&m.clusterAliveCount, uint64(aliveCount))
	if healthy {
		atomic.StoreUint32(&m.clusterHealthy, 1)
	} else {
		atomic.StoreUint32(&m.clusterHealthy, 0)
	}
	atomic.StoreUint64(&m.clusterGossipSent, gossipSent)
	atomic.StoreUint64(&m.clusterGossipRecv, gossipRecv)
}

// SetTransportStats sets UDP/TCP transport stats from the DNS servers.
func (m *MetricsCollector) SetTransportStats(udpPacketsRecv, udpPacketsSent, udpErrors, tcpConnAccept, tcpConnClosed, tcpMsgRecv, tcpErrors uint64) {
	if !m.config.Enabled {
		return
	}
	atomic.StoreUint64(&m.udpPacketsRecv, udpPacketsRecv)
	atomic.StoreUint64(&m.udpPacketsSent, udpPacketsSent)
	atomic.StoreUint64(&m.udpErrors, udpErrors)
	atomic.StoreUint64(&m.tcpConnAccept, tcpConnAccept)
	atomic.StoreUint64(&m.tcpConnClosed, tcpConnClosed)
	atomic.StoreUint64(&m.tcpMsgRecv, tcpMsgRecv)
	atomic.StoreUint64(&m.tcpErrors, tcpErrors)
}

// RecordUpstreamQuery records an upstream query.
func (m *MetricsCollector) RecordUpstreamQuery(server string) {
	if !m.config.Enabled {
		return
	}

	m.mu.RLock()
	counter, exists := m.upstreamQueries[server]
	m.mu.RUnlock()

	if !exists {
		m.mu.Lock()
		if m.upstreamQueries[server] == nil {
			var newCounter uint64
			m.upstreamQueries[server] = &newCounter
		}
		counter = m.upstreamQueries[server]
		m.mu.Unlock()
	}

	atomic.AddUint64(counter, 1)
}

// requireMetricsAuth wraps a handler with token-based authentication.
// The token is accepted via the Authorization header (Bearer token).
func (m *MetricsCollector) requireMetricsAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Without a token, Start only allows a loopback bind; serve local
		// scrapers, and still refuse any non-loopback peer as a backstop.
		if m.config.AuthToken == "" {
			if !isLoopbackPeer(r.RemoteAddr) {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			next(w, r)
			return
		}
		token := r.Header.Get("Authorization")
		token = strings.TrimPrefix(token, "Bearer ")
		if !constantTimeTokenEqual(token, m.config.AuthToken) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func isLoopbackPeer(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func constantTimeTokenEqual(got, want string) bool {
	if want == "" {
		return false
	}
	gotDigest := sha256.Sum256([]byte(got))
	wantDigest := sha256.Sum256([]byte(want))
	return subtle.ConstantTimeCompare(gotDigest[:], wantDigest[:]) == 1
}

// handleMetrics serves Prometheus-format metrics. The text is rendered in full
// before any of it is sent: rendering holds locks that every query takes, and
// writing to a scraper that reads slowly can block (F928).
func (m *MetricsCollector) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	var buf bytes.Buffer
	m.render(&buf)
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	_, _ = w.Write(buf.Bytes())
}

// render writes all metrics in the Prometheus text format.
var labelEscapes = strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`)

func (m *MetricsCollector) render(w *bytes.Buffer) {
	// Uptime
	uptime := nonNegativeDurationSince(m.startTime, time.Now()).Seconds()
	fmt.Fprintf(w, "# HELP nothingdns_server_uptime_seconds Server uptime in seconds\n")
	fmt.Fprintf(w, "# TYPE nothingdns_server_uptime_seconds gauge\n")
	fmt.Fprintf(w, "nothingdns_server_uptime_seconds %.2f\n\n", uptime)

	// Queries total
	fmt.Fprintf(w, "# HELP nothingdns_queries_total Total number of DNS queries received\n")
	fmt.Fprintf(w, "# TYPE nothingdns_queries_total counter\n")
	m.mu.RLock()
	for qtype, counter := range m.queriesTotal {
		if counter != nil {
			fmt.Fprintf(w, "nothingdns_queries_total{type=\"%s\"} %d\n", qtype, atomic.LoadUint64(counter))
		}
	}
	m.mu.RUnlock()
	fmt.Fprintln(w)

	// Responses total
	fmt.Fprintf(w, "# HELP nothingdns_responses_total Total number of DNS responses sent\n")
	fmt.Fprintf(w, "# TYPE nothingdns_responses_total counter\n")
	m.mu.RLock()
	for rcode, counter := range m.responsesTotal {
		if counter != nil {
			fmt.Fprintf(w, "nothingdns_responses_total{rcode=\"%d\"} %d\n", rcode, atomic.LoadUint64(counter))
		}
	}
	m.mu.RUnlock()
	fmt.Fprintln(w)

	// Cache metrics
	fmt.Fprintf(w, "# HELP nothingdns_cache_hits_total Total number of cache hits\n")
	fmt.Fprintf(w, "# TYPE nothingdns_cache_hits_total counter\n")
	fmt.Fprintf(w, "nothingdns_cache_hits_total %d\n\n", atomic.LoadUint64(&m.cacheHits))

	fmt.Fprintf(w, "# HELP nothingdns_cache_misses_total Total number of cache misses\n")
	fmt.Fprintf(w, "# TYPE nothingdns_cache_misses_total counter\n")
	fmt.Fprintf(w, "nothingdns_cache_misses_total %d\n\n", atomic.LoadUint64(&m.cacheMisses))

	// Blocklist metrics
	fmt.Fprintf(w, "# HELP nothingdns_blocklist_blocks_total Total number of blocked queries\n")
	fmt.Fprintf(w, "# TYPE nothingdns_blocklist_blocks_total counter\n")
	fmt.Fprintf(w, "nothingdns_blocklist_blocks_total %d\n\n", atomic.LoadUint64(&m.blocklistBlocks))

	// Rate limit metrics
	fmt.Fprintf(w, "# HELP nothingdns_rate_limited_total Total number of rate-limited queries\n")
	fmt.Fprintf(w, "# TYPE nothingdns_rate_limited_total counter\n")
	fmt.Fprintf(w, "nothingdns_rate_limited_total %d\n\n", atomic.LoadUint64(&m.rateLimited))

	// Upstream queries
	fmt.Fprintf(w, "# HELP nothingdns_upstream_queries_total Total number of upstream queries\n")
	fmt.Fprintf(w, "# TYPE nothingdns_upstream_queries_total counter\n")
	m.mu.RLock()
	for server, counter := range m.upstreamQueries {
		if counter != nil {
			fmt.Fprintf(w, "nothingdns_upstream_queries_total{server=\"%s\"} %d\n", labelEscapes.Replace(server), atomic.LoadUint64(counter))
		}
	}
	m.mu.RUnlock()
	fmt.Fprintln(w)

	// Latency histograms
	fmt.Fprintf(w, "# HELP nothingdns_query_duration_seconds Query latency distribution\n")
	fmt.Fprintf(w, "# TYPE nothingdns_query_duration_seconds histogram\n")
	m.latencyMu.RLock()
	for qtype, h := range m.latencyHists {
		cumulative := uint64(0)
		for i, label := range latencyLabels {
			cumulative += atomic.LoadUint64(&h.bucketCounts[i])
			fmt.Fprintf(w, "nothingdns_query_duration_seconds_bucket{type=\"%s\",le=\"%s\"} %d\n", qtype, label, cumulative)
		}
		// Read after the buckets: a query is added to the count before its
		// bucket, so +Inf is never below another bucket.
		count := atomic.LoadUint64(&h.totalCount)
		sum := atomic.LoadUint64(&h.sumNs)
		fmt.Fprintf(w, "nothingdns_query_duration_seconds_bucket{type=\"%s\",le=\"+Inf\"} %d\n", qtype, count)
		fmt.Fprintf(w, "nothingdns_query_duration_seconds_sum{type=\"%s\"} %.9f\n", qtype, float64(sum)/1e9)
		fmt.Fprintf(w, "nothingdns_query_duration_seconds_count{type=\"%s\"} %d\n", qtype, count)
	}
	m.latencyMu.RUnlock()
	fmt.Fprintln(w)

	// Cluster metrics
	fmt.Fprintf(w, "# HELP nothingdns_cluster_nodes_total Total number of cluster nodes\n")
	fmt.Fprintf(w, "# TYPE nothingdns_cluster_nodes_total gauge\n")
	fmt.Fprintf(w, "nothingdns_cluster_nodes_total %d\n\n", atomic.LoadUint64(&m.clusterNodeCount))

	fmt.Fprintf(w, "# HELP nothingdns_cluster_nodes_alive Number of alive cluster nodes\n")
	fmt.Fprintf(w, "# TYPE nothingdns_cluster_nodes_alive gauge\n")
	fmt.Fprintf(w, "nothingdns_cluster_nodes_alive %d\n\n", atomic.LoadUint64(&m.clusterAliveCount))

	fmt.Fprintf(w, "# HELP nothingdns_cluster_healthy Whether the cluster is healthy (1=healthy, 0=unhealthy)\n")
	fmt.Fprintf(w, "# TYPE nothingdns_cluster_healthy gauge\n")
	fmt.Fprintf(w, "nothingdns_cluster_healthy %d\n\n", atomic.LoadUint32(&m.clusterHealthy))

	fmt.Fprintf(w, "# HELP nothingdns_cluster_gossip_messages_sent_total Total gossip messages sent\n")
	fmt.Fprintf(w, "# TYPE nothingdns_cluster_gossip_messages_sent_total counter\n")
	fmt.Fprintf(w, "nothingdns_cluster_gossip_messages_sent_total %d\n\n", atomic.LoadUint64(&m.clusterGossipSent))

	fmt.Fprintf(w, "# HELP nothingdns_cluster_gossip_messages_received_total Total gossip messages received\n")
	fmt.Fprintf(w, "# TYPE nothingdns_cluster_gossip_messages_received_total counter\n")
	fmt.Fprintf(w, "nothingdns_cluster_gossip_messages_received_total %d\n\n", atomic.LoadUint64(&m.clusterGossipRecv))

	if m.unsavedZones != nil {
		fmt.Fprintf(w, "# HELP nothingdns_zones_unsaved Zones with a change that could not be written to disk and would be lost by a restart\n")
		fmt.Fprintf(w, "# TYPE nothingdns_zones_unsaved gauge\n")
		fmt.Fprintf(w, "nothingdns_zones_unsaved %d\n\n", m.unsavedZones())
	}

	// Transport metrics
	fmt.Fprintf(w, "# HELP nothingdns_udp_packets_received_total Total UDP packets received\n")
	fmt.Fprintf(w, "# TYPE nothingdns_udp_packets_received_total counter\n")
	fmt.Fprintf(w, "nothingdns_udp_packets_received_total %d\n\n", atomic.LoadUint64(&m.udpPacketsRecv))

	fmt.Fprintf(w, "# HELP nothingdns_udp_packets_sent_total Total UDP packets sent\n")
	fmt.Fprintf(w, "# TYPE nothingdns_udp_packets_sent_total counter\n")
	fmt.Fprintf(w, "nothingdns_udp_packets_sent_total %d\n\n", atomic.LoadUint64(&m.udpPacketsSent))

	fmt.Fprintf(w, "# HELP nothingdns_udp_errors_total Total UDP errors\n")
	fmt.Fprintf(w, "# TYPE nothingdns_udp_errors_total counter\n")
	fmt.Fprintf(w, "nothingdns_udp_errors_total %d\n\n", atomic.LoadUint64(&m.udpErrors))

	fmt.Fprintf(w, "# HELP nothingdns_tcp_connections_accepted_total Total TCP connections accepted\n")
	fmt.Fprintf(w, "# TYPE nothingdns_tcp_connections_accepted_total counter\n")
	fmt.Fprintf(w, "nothingdns_tcp_connections_accepted_total %d\n\n", atomic.LoadUint64(&m.tcpConnAccept))

	fmt.Fprintf(w, "# HELP nothingdns_tcp_connections_closed_total Total TCP connections closed\n")
	fmt.Fprintf(w, "# TYPE nothingdns_tcp_connections_closed_total counter\n")
	fmt.Fprintf(w, "nothingdns_tcp_connections_closed_total %d\n\n", atomic.LoadUint64(&m.tcpConnClosed))

	fmt.Fprintf(w, "# HELP nothingdns_tcp_messages_received_total Total TCP messages received\n")
	fmt.Fprintf(w, "# TYPE nothingdns_tcp_messages_received_total counter\n")
	fmt.Fprintf(w, "nothingdns_tcp_messages_received_total %d\n\n", atomic.LoadUint64(&m.tcpMsgRecv))

	fmt.Fprintf(w, "# HELP nothingdns_tcp_errors_total Total TCP errors\n")
	fmt.Fprintf(w, "# TYPE nothingdns_tcp_errors_total counter\n")
	fmt.Fprintf(w, "nothingdns_tcp_errors_total %d\n", atomic.LoadUint64(&m.tcpErrors))
}

// MetricsHistoryResponse is returned by GET /api/v1/metrics/history.
type MetricsHistoryResponse struct {
	Timestamps  []int64  `json:"timestamps"`
	Queries     []uint64 `json:"queries"`
	CacheHits   []uint64 `json:"cache_hits"`
	CacheMisses []uint64 `json:"cache_misses"`
	LatencyMs   []int64  `json:"latency_ms"`
	Count       int      `json:"count"`
}

// GetHistory returns the metrics history ring buffer data.
func (m *MetricsCollector) GetHistory() MetricsHistoryResponse {
	m.historyMu.RLock()
	defer m.historyMu.RUnlock()

	count := m.historyCount
	timestamps := make([]int64, count)
	queries := make([]uint64, count)
	cacheHits := make([]uint64, count)
	cacheMisses := make([]uint64, count)
	latencyMs := make([]int64, count)

	for i := 0; i < count; i++ {
		// Use proper modulo arithmetic to handle wrapping
		// Add historySize to ensure non-negative before modulo
		idx := (m.historyIndex - 1 - i + m.historySize) % m.historySize
		timestamps[i] = m.historyTimestamps[idx]
		queries[i] = m.historyQueries[idx]
		cacheHits[i] = m.historyCacheHits[idx]
		cacheMisses[i] = m.historyCacheMisses[idx]
		latencyMs[i] = m.historyUpstreamMs[idx]
	}

	return MetricsHistoryResponse{
		Timestamps:  timestamps,
		Queries:     queries,
		CacheHits:   cacheHits,
		CacheMisses: cacheMisses,
		LatencyMs:   latencyMs,
		Count:       count,
	}
}

// DashboardSnapshot is a point-in-time aggregate of the collector's counters,
// used to populate the dashboard stats endpoint with real values instead of
// the zeros it returned before (the fields below were never wired up).
type DashboardSnapshot struct {
	UptimeSeconds      int64
	QueriesTotal       uint64
	BlockedQueries     uint64
	QueriesPerSec      float64
	AvgUpstreamLatency int64 // milliseconds, most recent 1-minute history sample
}

// Snapshot returns the current aggregate counters for the dashboard.
func (m *MetricsCollector) Snapshot() DashboardSnapshot {
	var qtotal uint64
	m.mu.RLock()
	for _, v := range m.queriesTotal {
		qtotal += atomic.LoadUint64(v)
	}
	m.mu.RUnlock()

	secs := int64(nonNegativeDurationSince(m.startTime, time.Now()).Seconds())
	blocked := atomic.LoadUint64(&m.blocklistBlocks)

	// Recent query rate: prefer the delta between the two most recent history
	// samples (≈1-minute resolution). historyQueries holds the cumulative total
	// at each snapshot, so (newest-prev)/Δt is the recent per-second rate.
	var qps float64
	hasRecentRate := false
	var latency int64
	m.historyMu.RLock()
	if m.historyCount >= 2 {
		newest := (m.historyIndex - 1 + m.historySize) % m.historySize
		prev := (m.historyIndex - 2 + m.historySize) % m.historySize
		current, previous := m.historyQueries[newest], m.historyQueries[prev]
		dt := float64(m.historyTimestamps[newest] - m.historyTimestamps[prev])
		if dt > 0 && current >= previous {
			qps = float64(current-previous) / dt
			hasRecentRate = true
		}
	}
	if m.historyCount >= 1 {
		newest := (m.historyIndex - 1 + m.historySize) % m.historySize
		latency = m.historyUpstreamMs[newest]
	}
	m.historyMu.RUnlock()

	// Fall back to the lifetime average until at least two history samples
	// exist (the ring is populated once per minute).
	if !hasRecentRate && secs > 0 {
		qps = float64(qtotal) / float64(secs)
	}

	return DashboardSnapshot{
		UptimeSeconds:      secs,
		QueriesTotal:       qtotal,
		BlockedQueries:     blocked,
		QueriesPerSec:      qps,
		AvgUpstreamLatency: latency,
	}
}

func (m *MetricsCollector) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, `{"status":"healthy","uptime":"%s"}`, nonNegativeDurationSince(m.startTime, time.Now()).String())
}

func nonNegativeDurationSince(start, now time.Time) time.Duration {
	if now.Before(start) {
		return 0
	}
	return now.Sub(start)
}
