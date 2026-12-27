#!/usr/bin/env bash
# Renders the Helm chart with several sets of values and checks what comes out.
# Needs helm; no cluster. Usage: ./scripts/test-helm-chart.sh [nothingdns binary]
set -uo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1
CHART=deploy/helm/nothingdns
WORK="$(mktemp -d)"
trap 'rm -rf -- "${WORK}"' EXIT
BIN="${1:-}"
if [ -z "${BIN}" ]; then
    BIN="${WORK}/nothingdns"
    CGO_ENABLED=0 go build -o "${BIN}" ./cmd/nothingdns || exit 1
fi
export NOTHINGDNS_AUTH_SECRET=AuthSecret-1234567890-ABCDEFGHIJKLMNOPQRSTUVWXYZ
export NOTHINGDNS_ADMIN_PASSWORD=AdminPassword-1234567890-ABCDE
export NOTHINGDNS_METRICS_AUTH_TOKEN=MetricsToken-1234567890-ABCDEFGHIJKLMNOPQRSTUVWXYZ
export NOTHINGDNS_STORAGE_ENCRYPTION_KEY=a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90
export NOTHINGDNS_CLUSTER_ENCRYPTION_KEY=0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0
export POD_NAME=nothingdns-0 POD_IP=10.0.0.10
FAILURES=0
OUT="${WORK}/out.yaml"

result() { # label ok|other
    if [ "$2" = ok ]; then echo "ok   $1"; else echo "FAIL $1: $2"; FAILURES=$((FAILURES + 1)); fi
}
render() { # helm arguments
    helm template ndns "${CHART}" --namespace dns \
        --set-string auth.authSecret="${NOTHINGDNS_AUTH_SECRET}" \
        --set-string auth.adminPassword="${NOTHINGDNS_ADMIN_PASSWORD}" \
        --set-string auth.metricsAuthToken="${NOTHINGDNS_METRICS_AUTH_TOKEN}" \
        --set-string auth.storageEncryptionKey="${NOTHINGDNS_STORAGE_ENCRYPTION_KEY}" \
        --set-string auth.clusterEncryptionKey="${NOTHINGDNS_CLUSTER_ENCRYPTION_KEY}" \
        "$@" > "${OUT}" 2> "${WORK}/err"
}
# doc KIND: the rendered objects of that kind. has KIND TEXT: ok if TEXT is a
# line of one of them (surrounding space and "- " ignored).
doc() { awk -v kind="kind: $1" 'BEGIN { RS = "---\n" } index("\n" $0, "\n" kind "\n")' "${OUT}"; }
lines() { doc "$1" | sed 's/^[ -]*//'; }
has() { if lines "$1" | grep -Fxq -- "$2"; then echo ok; else echo "missing in $1: $2"; fi; }
hasnt() { if [ "$(has "$1" "$2")" = ok ]; then echo "present in $1: $2"; else echo ok; fi; }
config() { awk 'found && /^    / { sub(/^    /, ""); print; next } found && /^$/ { print; next } found { exit } /^  nothingdns\.yaml: \|/ { found = 1 }' "${OUT}" > "${WORK}/config.yaml"; }
valid() {
    config
    local log
    if log=$("${BIN}" -config "${WORK}/config.yaml" -validate-config 2>&1) && ! grep -q 'unknown' <<< "${log}"; then echo ok; else echo "${log}"; fi
}

render; result "defaults render" "$([ -s "${OUT}" ] && echo ok || cat "${WORK}/err")"
result "defaults: valid config" "$(valid)"
result "defaults: one pod at a time uses the volume" "$(has Deployment 'type: Recreate')"
result "defaults: port 53 without root" "$(has Deployment 'name: net.ipv4.ip_unprivileged_port_start')"
result "defaults: no command that the image does not have" "$(hasnt Deployment 'command: ["/bin/sleep", "5"]')"
result "defaults: probes use HTTP" "$(has Deployment 'scheme: HTTP')"

render --set replicaCount=2
result "two pods on one volume are refused" "$([ -s "${OUT}" ] && echo rendered || echo ok)"
render --set autoscaling.enabled=true
result "autoscaling on one volume is refused" "$([ -s "${OUT}" ] && echo rendered || echo ok)"
render --set replicaCount=2 --set persistence.enabled=false
result "two pods without a volume" "$(has Deployment 'replicas: 2')"

render --set-string config.http.tls_cert_file=/t/a.crt --set-string config.http.tls_key_file=/t/a.key \
    --set-string config.server.tls.cert_file=/t/a.crt --set-string config.server.tls.key_file=/t/a.key
result "TLS: probes use HTTPS" "$(has Deployment 'scheme: HTTPS')"
config
result "TLS: DoT is on" "$(grep -A1 '^  tls:' "${WORK}/config.yaml" | grep -q 'enabled: true' && echo ok || echo 'no enabled: true')"

for mode in swim raft; do
    render --set config.cluster.enabled=true --set config.cluster.consensus_mode="${mode}" \
        --set 'config.cluster.seed_nodes[0]=other-nothingdns-cluster:7946' \
        --set 'config.cluster.peers[0].node_id=other' --set 'config.cluster.peers[0].addr=other-nothingdns-cluster:7946'
    result "cluster ${mode}: valid config" "$(valid)"
    result "cluster ${mode}: seed nodes in the config" "$(has ConfigMap 'other-nothingdns-cluster:7946')"
    # shellcheck disable=SC2016 # literal text of the rendered config
    result "cluster ${mode}: advertises the pod address" "$(has ConfigMap 'bind_addr: "${POD_IP}"')"
    result "cluster ${mode}: POD_IP is set" "$(has Deployment 'name: POD_IP')"
    result "cluster ${mode}: gossip and Raft may come in" "$(doc NetworkPolicy | awk '/^  egress:/ { exit } { print }' | grep -c 'port: 7946' | sed 's/^2$/ok/')"
    result "cluster ${mode}: service for the peers" "$(has Service 'name: cluster-udp')"
done

render --set config.metrics.enabled=true --set monitoring.prometheusRule.enabled=true --set monitoring.serviceMonitor.enabled=true
result "alert names the job Prometheus gives the metrics service" "$(doc PrometheusRule | grep -q 'job=~"ndns-nothingdns-api|dns/ndns-nothingdns"' && echo ok || doc PrometheusRule | grep 'up{')"

cat > "${WORK}/rules.yaml" <<'EOF'
networkPolicy:
  ingressRules:
    - from: [{podSelector: {matchLabels: {role: dns-client}}}]
      ports: [{protocol: UDP, port: 53}]
    - from: [{podSelector: {matchLabels: {role: admin}}}]
      ports: [{protocol: TCP, port: 8080}]
EOF
VALUES="$(cat "${WORK}/rules.yaml")"
render -f - <<< "${VALUES}"
result "network policy: each rule once" "$(doc NetworkPolicy | awk '/^  egress:/ { exit } { print }' | grep -c 'from:' | sed 's/^2$/ok/')"
result "network policy: port 8080 only for its rule" "$(doc NetworkPolicy | grep -c 'port: 8080' | sed 's/^1$/ok/')"

if [ "${FAILURES}" -gt 0 ]; then echo "${FAILURES} check(s) failed"; exit 1; fi
echo "All chart checks passed"
