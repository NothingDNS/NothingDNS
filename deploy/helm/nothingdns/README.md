# NothingDNS Helm Chart

A production-grade DNS server with support for all major DNS protocols.

## TL;DR

```bash
git clone https://github.com/NothingDNS/NothingDNS.git && cd NothingDNS
helm install my-release deploy/helm/nothingdns \
  --set auth.authSecret="$(openssl rand -base64 32)" \
  --set auth.adminPassword="$(openssl rand -base64 24)" \
  --set auth.storageEncryptionKey="$(openssl rand -hex 32)"
```

The chart is installed from the repository; it is not published in a Helm
repository. Keep the storage encryption key (`helm get values my-release`): the
zone database cannot be read without it.

## Introduction

NothingDNS is a zero-dependency DNS server written in pure Go, implementing:
- **Authoritative DNS** with zone management and DNSSEC signing/validation
- **Recursive Resolution** with Qname minimization and 0x20 encoding
- **DNS Security** with DNSSEC, Cookies, ACLs, Rate Limiting, Blocklists, RPZ
- **All Standard Transports**: UDP, TCP, TLS (DoT), HTTPS (DoH), QUIC (DoQ), WebSocket, XoT

## Features

- **21-Stage Request Pipeline** for comprehensive DNS query processing
- **Hot Config Reload** without downtime (SIGHUP)
- **High Availability** with SWIM gossip or Raft consensus
- **Multi-Transport Support**: DoT, DoH, DoQ, XoT, WebSocket
- **Zero External Dependencies** (Go stdlib only)
- **Embedded Dashboard** with real-time stats

## Requirements

- Kubernetes 1.19+
- Helm 3.2.0+

## Installation

### Install Chart

See [TL;DR](#tldr).

### Configuration

See [NothingDNS Configuration Reference](https://github.com/nothingdns/NothingDNS/blob/main/docs/CONFIG_REFERENCE.md) for all available options.

#### Basic Configuration

```yaml
auth:
  authSecret: "<32+ byte random value>"
  adminPassword: "<admin password>"
  storageEncryptionKey: "<64 hex characters: openssl rand -hex 32>"

config:
  server:
    port: 53
    bind:
      - 0.0.0.0
  http:
    enabled: true
    bind: "0.0.0.0:8080"
  upstream:
    servers:
      - 1.1.1.1:53
      - 8.8.8.8:53
  cache:
    size: 10000
    prefetch: true
```

For pre-created Kubernetes Secrets, set `auth.existingSecret` to a Secret
containing `auth-secret`, `admin-password`, `storage-encryption-key` (64 hex
characters) and, when enabled, `metrics-auth-token` and `cluster-encryption-key`
(64 hex characters).

### Secret material substitution

The rendered ConfigMap writes secret-backed values as literal
`${NOTHINGDNS_AUTH_SECRET}`, `${NOTHINGDNS_ADMIN_PASSWORD}`,
`${NOTHINGDNS_STORAGE_ENCRYPTION_KEY}`, `${NOTHINGDNS_CLUSTER_ENCRYPTION_KEY}`,
and `${NOTHINGDNS_METRICS_AUTH_TOKEN}` placeholders (depending on which
features are enabled). This is **intentional, not a missing
substitution**: those env vars are wired into the Pod via
`secretKeyRef` (see `templates/deployment.yaml`), and NothingDNS's
custom YAML parser resolves `${VAR}` references at server startup via
`os.LookupEnv` (`internal/config/config.go`). Operators inspecting the
rendered ConfigMap with `kubectl get cm -o yaml` will see the placeholder
strings — that is the source-of-truth design, not a Helm templating bug.
If the env var is unset, the parser logs a warning and substitutes the
empty string, so verify the Secret keys you declared actually map onto
the pod's env vars before treating the deployment as healthy.

#### Production Configuration with DNSSEC

```yaml
auth:
  authSecret: "<32+ byte random value>"
  adminPassword: "<admin password>"
  storageEncryptionKey: "<64 hex characters: openssl rand -hex 32>"

config:
  server:
    port: 53
  http:
    enabled: true
    bind: "0.0.0.0:8080"
    tls_cert_file: /etc/nothingdns/tls/tls.crt
    tls_key_file: /etc/nothingdns/tls/tls.key
    doh_enabled: true
    doh_path: /dns-query
  upstream:
    servers:
      - 1.1.1.1:53
      - 8.8.8.8:53
  dnssec:
    enabled: true
    require_dnssec: false
```

The certificate comes from a Secret of yours: add it with `extraVolumes` and
`extraVolumeMounts`.

#### High Availability Cluster

A release is one node: its zone database belongs to one process, so
`replicaCount` stays 1 while persistence is enabled. Install one release per
node with the same values, a distinct `node_id` and the same encryption key.
Each release has a Service `<release>-nothingdns-cluster` for the other nodes.
Values for three releases `ns1`, `ns2` and `ns3`, with `--set
config.cluster.node_id=ns1` and so on:

```yaml
auth:
  clusterEncryptionKey: "<64 hex characters: openssl rand -hex 32>"

config:
  cluster:
    enabled: true
    consensus_mode: raft
    peers:
      - node_id: ns1
        addr: ns1-nothingdns-cluster:7946
      - node_id: ns2
        addr: ns2-nothingdns-cluster:7946
      - node_id: ns3
        addr: ns3-nothingdns-cluster:7946
```

With `consensus_mode: swim` (caches and node states only, no zone replication)
set `seed_nodes` to the other nodes' addresses instead of `peers`.

## Parameters

### General Parameters

| Parameter | Description | Default |
|-----------|-------------|---------|
| `replicaCount` | Pods; must be `1` while `persistence.enabled` | `1` |
| `image.repository` | Image repository | `ghcr.io/nothingdns/nothingdns` |
| `image.pullPolicy` | Image pull policy | `IfNotPresent` |
| `image.tag` | Image tag | the chart's `appVersion` |

### Server Parameters

| Parameter | Description | Default |
|-----------|-------------|---------|
| `config.server.port` | DNS port | `53` |
| `config.http.enabled` | Enable HTTP API and dashboard | `true` |
| `config.http.bind` | HTTP API / dashboard / DoH bind address | `0.0.0.0:8080` |
| `config.http.doh_enabled` | Enable DoH on the HTTP bind | `false` |
| `service.dotPort` | DNS over TLS service port | `853` |
| `config.xot.enabled` | Enable XoT on a distinct TCP listener | `false` |
| `config.xot.bind` / `service.xotPort` | XoT bind/service port | `:8853` / `8853` |
| `auth.authSecret` | HTTP session signing secret | required when HTTP is enabled |
| `auth.adminPassword` | Default admin password when no explicit users are configured | required when HTTP is enabled |
| `auth.storageEncryptionKey` | Persistent zone DB encryption key | required |

### Upstream Parameters

| Parameter | Description | Default |
|-----------|-------------|---------|
| `config.upstream.servers` | Upstream DNS servers | `["1.1.1.1:53", "8.8.8.8:53"]` |
| `config.upstream.strategy` | Upstream selection strategy | `round_robin` |
| `config.upstream.health_check` | Upstream health check interval | `30s` |

### Cache Parameters

| Parameter | Description | Default |
|-----------|-------------|---------|
| `config.cache.size` | Maximum cache entries | `10000` |
| `config.cache.default_ttl` | Default TTL (seconds) | `300` |
| `config.cache.max_ttl` | Maximum TTL (seconds) | `86400` |
| `config.cache.min_ttl` | Minimum TTL (seconds) | `0` |
| `config.cache.negative_ttl` | Negative-cache TTL (seconds) | `60` |
| `config.cache.serve_stale` | Serve stale cache entries on upstream failure | `true` |
| `config.cache.stale_grace_secs` | Stale-cache grace period (seconds) | `86400` |
| `config.cache.prefetch` | Enable prefetch | `true` |

### Security Parameters

| Parameter | Description | Default |
|-----------|-------------|---------|
| `auth.existingSecret` | Existing Secret with chart auth keys | `""` |
| `networkPolicy.enabled` | Restrict pod ingress/egress with NetworkPolicy | `true` |
| `networkPolicy.ingressRules` | Who may reach which ports, as NetworkPolicy rules; the metrics and cluster ports are added when enabled | all clients, DNS and API ports |
| `securityContext.readOnlyRootFilesystem` | Run container with read-only root filesystem | `true` |
| `securityContext.runAsNonRoot` | Require non-root runtime user | `true` |

### Cluster Parameters

| Parameter | Description | Default |
|-----------|-------------|---------|
| `config.cluster.enabled` | Enable clustering | `false` |
| `config.cluster.node_id` | Unique node ID; defaults to pod name when empty | `""` |
| `config.cluster.consensus_mode` | SWIM or Raft | `swim` |
| `config.cluster.peers` / `config.cluster.seed_nodes` | Raft members / SWIM seed nodes | `[]` |
| `config.cluster.gossip_port` | Gossip port | `7946` |
| `auth.clusterEncryptionKey` | Cluster encryption key when clustering is enabled | required for cluster |

## Persistence

The chart mounts a PersistentVolumeClaim at `/var/lib/nothingdns` for:
- Cache persistence
- Session storage
- Zone modifications
- WAL journals

| Parameter | Description | Default |
|-----------|-------------|---------|
| `persistence.enabled` | Enable persistence | `true` |
| `persistence.storageClass` | Storage class | `default` |
| `persistence.size` | Volume size | `10Gi` |

## Dashboard

The embedded React dashboard is served at the HTTP port (default: 8080). It provides:
- Real-time query statistics
- Cache hit/miss ratios
- Zone management
- Cluster status
- Log viewer

## Metrics

Prometheus metrics use the dedicated metrics listener configured by
`config.metrics.port` and `config.metrics.path`. When metrics are enabled,
set `auth.metricsAuthToken` or provide `metrics-auth-token` in
`auth.existingSecret`. Enabling `monitoring.serviceMonitor` or
`monitoring.podMonitor` renders Secret-backed scrape authorization; either
monitor fails rendering when `config.metrics.enabled=false`.

### Recommended Prometheus Rules

```yaml
monitoring:
  prometheusRule:
    enabled: true
    # Added to the chart's own alerts:
    rules:
      - alert: NothingDNSErrors
        expr: rate(nothingdns_responses_total{rcode="2"}[5m]) > 0
        for: 5m
        labels:
          severity: warning
        annotations:
          description: NothingDNS is answering SERVFAIL
```

## Security

### Network Policies

The chart includes network policies by default. Update `networkPolicy.enabled` to `false` to disable.

### Security Context

```yaml
securityContext:
  runAsNonRoot: true
  runAsUser: 65534
  readOnlyRootFilesystem: true
  capabilities:
    drop:
      - ALL
    add:
      - NET_BIND_SERVICE
```

## Troubleshooting

### DNS Queries Not Working

1. Check if the server is running:
   ```bash
   kubectl logs -l app.kubernetes.io/name=nothingdns
   ```

2. Verify the service is exposed:
   ```bash
   kubectl get svc -l app.kubernetes.io/name=nothingdns
   ```

3. Test DNS resolution:
   ```bash
   kubectl run -it --rm dns-test --image=busybox --restart=Never -- \
     nslookup kubernetes.default.svc.cluster.local
   ```

### Cluster Not Forming

1. Verify all nodes have unique `node_id` values
2. Check gossip port (default 7946) is accessible
3. Ensure `encryption_key` is set (required for multi-node)
4. Check cluster status via dashboard or API:
   ```bash
   curl http://<node>:8080/api/v1/cluster/status
   ```

### DNSSEC Validation Failing

1. Verify `dnssec.enabled: true` in configuration
2. Check trust anchors are configured correctly
3. Verify system time is correct
4. Check logs for specific validation errors

## Development

### Local Development with Helm

```bash
# Clone repository
git clone https://github.com/nothingdns/NothingDNS.git
cd NothingDNS

# Dry run installation
helm install my-release deploy/helm/nothingdns --dry-run --debug -f my-values.yaml
```

### Building the Chart

```bash
helm package deploy/helm/nothingdns
```

## License

Copyright 2024 NothingDNS Authors. Apache License 2.0.
