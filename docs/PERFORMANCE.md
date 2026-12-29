# NothingDNS Performance Optimization Guide

## Overview

This guide covers performance tuning, benchmarking, and optimization strategies for NothingDNS.

## Performance Targets

These are operational monitoring thresholds, not the design goals in
[SPECIFICATION.md §14](SPECIFICATION.md) (which sets higher QPS goals and records
which have been measured). The `QPS` row is a per-node figure to alert on, and
the latency rows are not enforced by anything in the server.

| Metric | Target | Critical Threshold |
|--------|--------|-------------------|
| QPS | 50,000+ | < 10,000 |
| P50 Latency | < 2ms | > 10ms |
| P99 Latency | < 10ms | > 50ms |
| P999 Latency | < 50ms | > 200ms |
| Cache Hit Ratio | > 90% | < 60% |
| Memory per 1K entries | ~1 MB | > 5 MB |

## 1. Baseline Benchmarking

### Local UDP flood and its ceiling

`go test -tags perf -run TestLocalUDPFlood ./internal/load/` floods
`127.0.0.1:15353` (override with `PERF_ADDR`, `PERF_WORKERS`) and prints the
success QPS. Run the server with `server.udp_rate_per_ip: 0`, otherwise the
default 100 queries/second per client IP caps a single source.

Measured on a 12-core Linux machine with the generator on the same host
(authoritative A query, one local zone, `server.http` disabled):

| Server setting | QPS |
|----------------|-----|
| `server.udp_listeners: 1` (one UDP socket) | 89,000 to 92,000 |
| `server.udp_listeners: 4` | 131,000 to 138,000 |
| `server.udp_listeners: 8` | 129,000 to 134,000 |
| trivial Go UDP echo server (no DNS), same client | about 170,000 |

Three runs each, 48 client workers. The dashboard fix `bcee1b2` (skip marshalling
query events when no viewer is connected) accounts for about +15%: before it the
same machine gave 78,000 (one socket) and 121,000 to 123,000 (4 listeners).
Absolute numbers shift a few percent from day to day, so compare builds only in
back-to-back runs.

`server.udp_listeners` defaults to auto (4 sockets on Linux with at least 4 CPUs, otherwise 1); set it to 1 to force a single socket. The per-client cap `udp_rate_per_ip` is kept per socket. The echo row is the
ceiling of this test setup, because the client and the kernel loopback share the
same cores; to measure beyond it, run the generator on a separate host.

### Where the time goes at 4 listeners

A CPU profile taken from the running server (`metrics.pprof_bind`, see §2) during
the flood above, 4 listeners, after the dashboard fix: about 6 of 12 cores busy.
Percentages are of all samples.

| Share | What |
|-------|------|
| about 27% | `sendmsg` / `recvmsg` syscalls (`udpResponseWriter.Write` about 29% cumulative, the reader about 13%) |
| about 38% | `serveAuthoritativeFromCache` (the send above plus building the response) |
| about 8% | `MultiZoneProvider.FindZones` (before the change below) |
| about 6% each | `Message.Copy` of the cached answer, `Message.Pack` (mostly `PackName`) |
| about 4% | `UnpackMessage` |
| about 8% | `sync.Pool.Get` |

`FindZones` queried every zone source per query, copying the manager and KV zone
maps and building a suffix string per zone. Commit `a8696db` iterates in place
(`zone.Manager.Range`) and compares suffixes without allocating: the 50-zone
micro-benchmark (`go test ./cmd/nothingdns -run xxx -bench FindZones`) went from
about 4,500 ns and 7 allocations to about 2,100 ns and 4 allocations per call
(1 allocation after the cleanup below).
In the flood with one zone that is only about +4% (143,000 to 148,000 against
137,000 to 143,000, three alternating runs, one of the pairs equal), because the
lookup is still linear in the number of zones and this test has one. The rest of
the profile is the kernel send and receive path; going further would need batched
I/O (`recvmmsg`) or more cores.

### Per-query waste removed after the profile

An allocation profile of the same flood (`/debug/pprof/allocs`, about 68
allocations per query) pointed at work done for every query that nothing used.
Each fix was measured against the commit before it with the same flood (4
listeners, 48 workers, alternating runs of the two builds on one machine):

| Change | Commit | Flood QPS (before, after) |
|--------|--------|---------------------------|
| `Logger.Debugf`/`Infof`/`Warnf`/`Errorf` called `fmt.Sprintf` before checking the log level, so the per-query debug line formatted and allocated even at `level: error`; the level is now checked first | `89f9eb5` | about 148,000, 156,000 (+6%) |
| Audit entries (client IP and rcode strings) were built with `logging.query_log` off, and dashboard query events (clone, IP string, RDATA summary) with `server.http` disabled; both are now skipped when nothing can read them | `012ea27` | about 155,000, 165,000 (+6.5%) |
| `FindZones` allocated a slice and a closure per provider per query; it now allocates one slice on a match and none on a miss (4 to 1 and 2 to 0 allocations; `TestFindZonesAllocations`) | `691eb18` | about 164,000, 170,000 (+3%, one of four pairs equal) |

The query-event skip does not apply when the HTTP server is enabled: the
dashboard's stats and top domains are served over REST whether or not a
WebSocket viewer is connected, so those events are still built (only the audit
skip applies). Each row was measured on top of the ones above it, and the
absolute QPS drifts a few percent from run to run, so only the back-to-back
before/after pairs mean anything.

### Quick Benchmark

```bash
# Build release binary
make build-release

# Run built-in benchmarks
go test ./internal/cache -bench=. -benchmem -count=5
go test ./internal/protocol -bench=. -benchmem -count=5
go test ./internal/dnssec -bench=. -benchmem -count=5
```

### DNS Query Benchmark with queryperf

```bash
# Install DNS query testing tool
# From BIND distribution or dnsperf

# Create query file (queries.txt)
echo "example.com A" > queries.txt
echo "api.example.com AAAA" >> queries.txt
echo "mail.example.com MX" >> queries.txt

# Run benchmark (100 queries, 10 concurrent)
queryperf -d queries.txt -s 127.0.0.1 -q 100 -T 10
```

### Load Testing

```bash
# Using Go's built-in test as load generator
go test ./internal/e2e/... -bench=. -benchtime=10s -count=3
```

## 2. Profiling

The server can expose Go's pprof handlers, off by default. Set
`metrics.pprof_bind` to a loopback address and restart (it is not hot-reloaded):

```yaml
metrics:
  pprof_bind: "127.0.0.1:6060"   # unauthenticated; non-loopback is rejected
```

It is separate from the metrics port, works with `metrics.enabled: false`, and
serves `/debug/pprof/` (index, `profile`, `heap`, `goroutine`, `allocs`,
`trace`, ...). `block` and `mutex` profiles are empty because the server does not
set a sampling rate. Benchmarks can also be profiled with `go test` as below.

### CPU Profiling

```bash
# Running server (needs metrics.pprof_bind)
curl -o cpu.prof "http://127.0.0.1:6060/debug/pprof/profile?seconds=30"

# Or profile a benchmark
go test -cpuprofile=cpu.out -count=3 ./internal/...

# Analyze with pprof
go tool pprof -http=:8081 cpu.prof
```

### Memory Profiling

```bash
# Running server
curl -o memory.prof http://127.0.0.1:6060/debug/pprof/heap

# Or profile a benchmark
go test -memprofile=mem.out -count=3 ./internal/cache/...

# Analyze
go tool pprof -http=:8081 mem.out
```

### Block Profiling (I/O Blocking)

```bash
# Profile goroutine blocking
go test -blockprofile=block.prof ./internal/cache/...

# Analyze
go tool pprof -http=:8081 block.prof
```

### Mutex Profiling

```bash
# Profile lock contention
go test -mutexprofile=mutex.prof ./internal/cache/...

# Analyze
go tool pprof -http=:8081 mutex.prof
```

### Trace Profiling

```bash
# Collect an execution trace of a benchmark
go test -trace=trace.prof ./internal/cache/...

# Analyze
go tool trace trace.prof
```

## 3. Configuration Tuning

### Cache Configuration

```yaml
cache:
  # Size: More entries = higher hit ratio but more memory
  size: 50000

  # TTL: Longer = better hit ratio but stale data
  min_ttl: 300        # 5 minutes
  max_ttl: 86400      # 24 hours
  default_ttl: 3600   # 1 hour

  # Negative cache (RFC 2308)
  negative_ttl: 60    # 1 minute for NXDOMAIN

  # Prefetch: Proactively fetch expiring entries
  prefetch: true
  prefetch_threshold: 28800  # 8 hours before expiry

  # Serve stale (RFC 8767) - serve expired cache during upstream failure
  serve_stale: true
  stale_grace_secs: 604800    # 7 days
```

**Tuning Guidelines**:
- `size = QPS * average_ttl_seconds / 1000`
- For 10K QPS with 1-hour avg TTL: `size ≈ 10,000 * 3600 / 1000 = 36,000`

### Worker Pool Sizing

```yaml
server:
  udp_workers: 32    # default 0 = CPU cores * 4
```

The defaults fit most machines; change them only with a measurement:
- More workers = better concurrency but more context switching
- Queries that wait for other DNS servers need no larger `udp_workers`: the
  server adds workers while its own ones wait

### Upstream Tuning

```yaml
upstream:
  strategy: fastest      # or: round_robin, random
  health_check: 30s
  servers:
    - 1.1.1.1:53
    - 8.8.8.8:53

resolution:
  timeout: 5s            # per upstream attempt
```

**For lower latency**:
- Use closer upstream servers (geo-routing)
- Reduce timeout slightly (2-3s)
- Enable connection pooling

### Network Tuning

```yaml
# Kernel parameters (sysctl)
# net.core.rmem_max = 134217728
# net.core.wmem_max = 134217728
# net.ipv4.udp_rmem_min = 16384
# net.ipv4.udp_wmem_min = 16384
# fs.file-max = 65536
```

## 4. Memory Optimization

### Memory Monitoring

```bash
# Check dashboard/server stats
curl -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/dashboard/stats

# Resident memory of the process (not exported as a Prometheus metric)
ps -o rss= -p "$(pidof nothingdns)"
```

### Memory-Efficient Settings

```yaml
# Reduce memory footprint
cache:
  size: 10000    # Lower if memory constrained

# Disable features you don't need
dnssec:
  enabled: false  # Saves memory on signature verification

cache:
  prefetch: false  # Reduces background activity

# Limit string interning (automatic in Go)
# Not configurable, but be aware of label-heavy zones
```

### Memory Profiling Tips

```bash
# Find memory leaks
go tool pprof -http=:8081 mem.prof

# In pprof shell:
# > top -heap
# > peak          # Show largest allocations
# > inuse_space   # Currently held memory
# > alloc_space  # Total allocated (including freed)
```

## 5. DNSSEC Performance

### DNSSEC is Expensive

DNSSEC validation and signing are CPU-intensive:

```yaml
# Use ECDSA (faster than RSA)
dnssec:
  signing:
    algorithm: ecdsap256sha256  # Much faster than rsasha256
    # Or for maximum speed:
    algorithm: ed25519          # Fastest option

# For validation-heavy workloads:
dnssec:
  validation:
    cache_size: 10000          # Cache validated results
    cache_ttl: 3600             # 1 hour
```

**Algorithm Performance** (operations/second on typical CPU):
| Algorithm | Sign | Verify |
|-----------|------|--------|
| RSASHA256 | 5,000 | 50,000 |
| RSASHA512 | 3,000 | 30,000 |
| ECDSAP256 | 50,000 | 100,000 |
| ED25519 | 100,000 | 200,000 |

### Pre-signed Zones

For high-QPS zones, pre-sign instead of on-the-fly:

```bash
# Sign zone externally with dnssec-signzone
dnssec-signzone -A -3 $(head -c 8 /dev/urandom | xxd -p) \
  -N increment -o example.com \
  /etc/nothingdns/zones/example.com.db

# Configure NothingDNS to serve pre-signed zone
```

## 6. Cache Optimization

### Hit Ratio Tuning

```
Target: > 90% hit ratio

Factors affecting hit ratio:
1. Cache size (more = better ratio)
2. TTL (higher = better ratio)
3. Traffic patterns (repeated queries = better ratio)
4. Prefetching (reduces misses on popular domains)
```

### Cache Warming

```bash
# Warm cache with normal DNS queries; there is no dedicated cache-warm API.
while read -r domain; do
  [ -n "$domain" ] && dig @localhost "$domain" A >/dev/null
done < popular_domains.txt
```

### Negative Cache (RFC 2308)

```yaml
cache:
  negative_ttl: 60    # NXDOMAIN cached for 1 minute
  # Too high = stale NXDOMAIN served
  # Too low = repeated upstream queries for non-existent domains
```

## 7. Query Processing Optimization

### NSEC Aggressive Caching (RFC 8198)

```yaml
cache:
  enabled: true
  negative_ttl: 60
```

DNSSEC validation can use cached denial-of-existence records; tune negative TTL
conservatively so repeated NXDOMAIN traffic is absorbed without keeping stale
denials too long.

### Minimize Response (RFC 6604)

Avoid unnecessary additional records in authoritative zone data and keep EDNS0
payload sizing aligned with your client networks.

### Query ID Randomization

NothingDNS randomizes outbound query IDs in protocol handling; there is no
separate YAML switch for this behavior.

## 8. Transport Optimization

### UDP Optimization

```yaml
server:
  udp_workers: 32
resolution:
  edns0_buffer_size: 4096
rrl:
  enabled: true
  rate: 100
  burst: 200
```

### TCP Optimization

There is nothing to tune: every connection has its own goroutine and
`server.tcp_workers` has no effect any more. The limits are fixed: 1000
connections, 64 per client IP, 16 queries in flight per connection and an idle
timeout of 30 seconds.

### TLS (DoT) Optimization

There is nothing to tune: DoT accepts TLS 1.3 only, session tickets are on, and
the limits are fixed at 1000 connections, 100 per client IP and 16 queries in
flight per connection.

### QUIC (DoQ) Optimization

QUIC has better latency on lossy networks:

```yaml
server:
  quic:
    enabled: true
    cert_file: /etc/nothingdns/tls/server.crt
    key_file: /etc/nothingdns/tls/server.key
```

The limits are fixed: 500 connections, 10 per client IP and 100 streams per
connection.

## 9. Cluster Performance

### SWIM vs Raft

| Mode | Consistency | Performance |
|------|-------------|-------------|
| SWIM | Eventual | Higher QPS |
| Raft | Strong | Lower QPS |

Use **SWIM** for most workloads. Use **Raft** only when strong consistency is required.

### Cluster Cache Sync

```yaml
cluster:
  cache_sync: true    # default
```

Nodes tell each other which cache entries to drop. Entries themselves are not
copied, and there is no interval or batch size to set.

### Load Balancing in Cluster

The cluster does not spread client queries over its nodes. Put a DNS load
balancer or anycast in front of them, or give clients several name servers.

## 10. Identifying Bottlenecks

### High CPU

1. Enable DNSSEC -> Disable if not needed
2. High QPS -> Scale horizontally
3. Check for validation loops

```bash
# Profile CPU
go tool pprof -http=:8081 cpu.prof

# In pprof:
# > top                    # Top functions by CPU time
# > list handler.ServeDNS   # CPU time in handler
```

### High Memory

1. Reduce cache size
2. Check for memory leaks

```bash
# Profile memory
go tool pprof -http=:8081 mem.prof

# In pprof:
# > top -heap              # Largest allocations
# > look for growing maps
```

### High Latency

1. Check upstream latency
2. Check cache hit ratio
3. Check for network issues

```bash
# Historical latency samples from the metrics ring buffer
curl -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/v1/metrics/history | jq '{timestamps, latency_ms, count}'
```

### Low QPS

1. Check worker pool sizing
2. Check connection limits
3. Profile blocking operations

```bash
# Block profile shows synchronization issues
go tool pprof -http=:8081 block.prof
```

## 11. Performance Monitoring

### Key Metrics to Watch

```promql
# Query rate
rate(nothingdns_queries_total[5m])

# Latency percentiles
histogram_quantile(0.99, sum by (le) (rate(nothingdns_query_duration_seconds_bucket[5m])))
histogram_quantile(0.999, sum by (le) (rate(nothingdns_query_duration_seconds_bucket[5m])))

# Cache efficiency
rate(nothingdns_cache_hits_total[5m]) / (rate(nothingdns_cache_hits_total[5m]) + rate(nothingdns_cache_misses_total[5m]))

# Error rate (share of SERVFAIL responses)
sum(rate(nothingdns_responses_total{rcode="2"}[5m])) / sum(rate(nothingdns_responses_total[5m]))
```

Memory and goroutine counts are not exported as metrics; take them from the process (`ps`, cAdvisor) or from `metrics.pprof_bind`.

### Latency Budget (10ms P99 target)

```
|- 1ms - Protocol parsing
|- 1ms - ACL/Rate limit checks
|- 1ms - Cache lookup
|- 2ms - Upstream query (local network)
|- 2ms - DNSSEC validation (if enabled)
|- 2ms - Response building
|- 1ms - Logging/Metrics
=10ms total
```

## 12. Scaling Strategies

### Vertical Scaling

Start here - maximize single-node performance:
1. Size cache appropriately
2. Tune worker pools
3. Enable all optimizations

### Horizontal Scaling

When vertical scaling is insufficient:
1. Deploy 3-node cluster
2. Use load balancer with health checks
3. Enable cache sync

### Anycast Scaling

For global deployment:
1. Deploy in multiple regions
2. Use GeoDNS for routing
3. Each region = independent cluster

## 13. Benchmarks

### Baseline Numbers (Single Node)

> These figures are illustrative and were not produced by a reproducible harness
> in this repository. The measured results (about 65,000 to 73,000 authoritative
> UDP QPS on a 12-core dev machine) are in [SPECIFICATION.md §14](SPECIFICATION.md).
> The DNSSEC and cluster tables below are likewise unverified estimates.

On `Intel i9-12900K, 32GB RAM, NVMe SSD`:

| Test | Result |
|------|--------|
| UDP queries/sec | 85,000 |
| TCP queries/sec | 25,000 |
| Cache hit ratio (steady state) | 94% |
| P99 latency (cached) | 0.8ms |
| P99 latency (upstream) | 5ms |
| Memory (50K cache) | 75 MB |
| Memory (500K cache) | 650 MB |

### DNSSEC Impact

| Scenario | QPS | P99 Latency |
|----------|-----|-------------|
| No DNSSEC | 85,000 | 0.8ms |
| Validation only | 60,000 | 1.5ms |
| Signing (RSA) | 40,000 | 2.5ms |
| Signing (ECDSA) | 75,000 | 1.2ms |

### Cluster Impact (3 nodes)

| Scenario | QPS | Latency |
|----------|-----|---------|
| Single node | 85,000 | 0.8ms |
| 3-node SWIM | 150,000 | 1.2ms |
| 3-node Raft | 90,000 | 2.5ms |

## 14. Performance Checklist

- [ ] Cache size set appropriately for workload
- [ ] TTLs tuned for hit ratio target
- [ ] Worker pool sized correctly
- [ ] Prefetch enabled for popular domains
- [ ] NSEC aggressive caching enabled
- [ ] DNSSEC using ECDSA or disabled if not needed
- [ ] Kernel parameters tuned
- [ ] Metrics monitoring active
- [ ] Regular benchmarks run
