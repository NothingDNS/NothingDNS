#!/usr/bin/env bash
# Regression tests for install.sh, setup.sh, update.sh, uninstall.sh and the
# backup scripts. The scripts' own functions run against a temporary directory;
# sudo, curl, systemctl and similar commands are replaced by stubs, so nothing
# on the host is changed and no network is used.
#
# Usage: ./scripts/test-installers.sh [directory with the scripts to test]
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="${1:-${ROOT}}"
WORK="$(mktemp -d)"
trap 'rm -rf -- "${WORK}"' EXIT
FAILURES=0

check() { # label expected actual
    if [ "$2" = "$3" ]; then
        printf 'ok   %s\n' "$1"
    else
        printf 'FAIL %s\n  EXPECTED: %s\n  ACTUAL:   %s\n' "$1" "$2" "$3"
        FAILURES=$((FAILURES + 1))
    fi
}

# Stubs, first in PATH.
STUBS="${WORK}/stubs"
mkdir "${STUBS}"
cat > "${STUBS}/sudo" <<'EOF'
#!/bin/bash
echo "sudo $*" >> "${STUB_LOG}"
case "$1" in
    chown|useradd|adduser|addgroup|pkill|journalctl) exit 0 ;;
esac
exec "$@"
EOF
cat > "${STUBS}/systemctl" <<'EOF'
#!/bin/bash
echo "systemctl $*" >> "${STUB_LOG}"
case "$1" in
    stop) rm -f "${STUB_STATE}/running" ;;
    start|restart) if "${STUB_BIN}/nothingdns" -starts; then touch "${STUB_STATE}/running"; fi ;;
    is-active) [ -f "${STUB_STATE}/running" ] ;;
    list-unit-files|is-enabled) exit 1 ;;
esac
EOF
cat > "${STUBS}/curl" <<'EOF'
#!/bin/bash
out=""; url=""
while [ $# -gt 0 ]; do
    case "$1" in
        -o) out="$2"; shift ;;
        -w|-X|-H|-d|--max-time) shift ;;
        http*) url="$1" ;;
    esac
    shift
done
running=no; [ -f "${STUB_STATE}/running" ] && running=yes
echo "curl running=${running} ${url}" >> "${STUB_LOG}"
case "${url}" in
    */releases/latest) echo '"tag_name": "v9.9.9"' ;;
    */auth/bootstrap) printf '{"error":"Old password required"}\n409' ;;
    http://127.0.0.1*) [ "${running}" = yes ] ;;
    *) [ -f "${STUB_STATE}/release/${url##*/}" ] || exit 22; cp "${STUB_STATE}/release/${url##*/}" "${out}" ;;
esac
EOF
printf '#!/bin/bash\nexit 0\n' > "${STUBS}/sleep"
chmod +x "${STUBS}"/*

# functions_of SCRIPT: the script without its final call of main, with its
# directories moved below ${CASE}.
functions_of() {
    sed -e '/^main "\$@"/d' \
        -e "s#/etc/nothingdns#${CASE}/etc#g; s#/var/lib/nothingdns#${CASE}/data#g; s#/var/log/nothingdns#${CASE}/log#g; s#/usr/local/bin#${CASE}/bin#g; s#/etc/systemd/system/#${CASE}/unit/#g; s#/etc/resolv.conf#${CASE}/resolv.conf#g" \
        "${SRC}/$1"
}

# new_case NAME: a directory with a running installation.
new_case() {
    CASE="${WORK}/$1"
    mkdir -p "${CASE}"/{etc/zones,data,log,bin,unit,state/release}
    export STUB_LOG="${CASE}/log.txt" STUB_STATE="${CASE}/state" STUB_BIN="${CASE}/bin"
    : > "${STUB_LOG}"
    cat > "${CASE}/etc/nothingdns.yaml" <<'EOF'
server:
  port: 53
storage:
  data_dir: /data
  encryption_key: "0101"
acl:
  - name: mine
EOF
}

# run SCRIPT COMMANDS: runs COMMANDS after loading the functions of SCRIPT, on
# a new session without a terminal.
run() {
    functions_of "$1" > "${CASE}/functions.sh"
    PATH="${STUBS}:${PATH}" setsid -w bash -c "source '${CASE}/functions.sh'; $2" > "${CASE}/out.txt" 2>&1 < /dev/null
}
count() { if [ -f "$2" ]; then grep -c -- "$1" "$2"; else echo 0; fi; }

# --- setup.sh keeps an existing configuration when it cannot ask (F987)
new_case setup
run setup.sh 'LATEST_VERSION=v9.9.9; create_config'
check "setup.sh without a terminal keeps the config" 1 "$(count 'name: mine' "${CASE}/etc/nothingdns.yaml")"

new_case setup_overwrite
run setup.sh 'LATEST_VERSION=v9.9.9; is_interactive() { true; }; read() { REPLY=y; }; create_config'
check "setup.sh overwrite keeps the storage key" 1 "$(count '^  encryption_key: "0101"' "${CASE}/etc/nothingdns.yaml")"
check "setup.sh overwrite keeps a copy" 1 "$(cat "${CASE}"/etc/nothingdns.yaml.*bak* 2>/dev/null | grep -c 'name: mine')"

# --- install.sh: overwriting the config keeps the storage key and a copy (F988)
new_case overwrite
run install.sh 'LATEST_VERSION=v9.9.9; is_interactive() { true; }; read_reply() { REPLY=y; }; create_config 53'
check "install.sh overwrite writes a new config" 1 "$(count '^allow_recursion:' "${CASE}/etc/nothingdns.yaml")"
check "install.sh overwrite keeps the storage key" 1 "$(count '^  encryption_key: "0101"' "${CASE}/etc/nothingdns.yaml")"
check "install.sh overwrite keeps a copy" 1 "$(cat "${CASE}"/etc/nothingdns.yaml.*bak* 2>/dev/null | grep -c 'name: mine')"

# --- install.sh: existing dashboard users stay (F989)
new_case users
echo '{"users":["alice"]}' > "${CASE}/data/users.json"
printf '#!/bin/bash\nexit 0\n' > "${CASE}/bin/nothingdns"; chmod +x "${CASE}/bin/nothingdns"; touch "${STUB_STATE}/running"
run install.sh 'create_bootstrap_user; print_login_summary'
check "install.sh keeps users.json" 1 "$(count alice "${CASE}/data/users.json")"
check "install.sh writes no login that does not work" 0 "$(count '^password:' "${CASE}/etc/credentials")"

# --- install.sh: no terminal means no prompt (F999)
new_case tty
run install.sh 'is_interactive && echo interactive || echo automatic'
check "install.sh detects a missing terminal" automatic "$(cat "${CASE}/out.txt")"

# --- install.sh: process names need root; its own server is not a conflict (F999)
new_case port53
printf '#!/bin/bash\nif [ -n "${AS_ROOT:-}" ]; then n=%s; fi; echo "udp UNCONN 0 0 0.0.0.0:53 0.0.0.0:* $n"\n' "'users:((\"nothingdns\",pid=1,fd=3))'" > "${CASE}/ss"
run install.sh "chmod +x '${CASE}/ss'; ss() { '${CASE}/ss' \"\$@\"; }; sudo() { AS_ROOT=1 '${CASE}/ss'; }; check_port_53 && echo free || echo conflict"
check "install.sh does not take its own server for a conflict" free "$(cat "${CASE}/out.txt")"

# --- update.sh (F1007)
release() { # exit status of the new server when it is started
    printf '#!/bin/bash\ncase "$1" in -version) echo 9.9.9;; -starts) exit %s;; esac\n' "$1" > "${STUB_STATE}/release/nothingdns-linux-amd64"
    echo new > "${STUB_STATE}/release/dnsctl-linux-amd64"
    (cd "${STUB_STATE}/release" && sha256sum nothingdns-* dnsctl-* > SHA256SUMS)
    printf '#!/bin/bash\ncase "$1" in -version) echo 1.0.0;; esac\n' > "${CASE}/bin/nothingdns"
    echo old > "${CASE}/bin/dnsctl"
    chmod +x "${CASE}/bin/nothingdns" "${STUB_STATE}/release/nothingdns-linux-amd64"
    touch "${STUB_STATE}/running"
}
update() { run update.sh 'detect_os() { PLATFORM=linux-amd64; }; main'; }
state() { [ -f "${STUB_STATE}/running" ] && echo running || echo stopped; }
new_case update_ok; release 0; update
check "update.sh installs the new version" "9.9.9 new running" "$("${CASE}/bin/nothingdns" -version) $(cat "${CASE}/bin/dnsctl") $(state)"
check "update.sh downloads nothing while the server is stopped" 0 "$(count 'running=no https' "${STUB_LOG}")"
new_case update_badsum; release 0; echo broken >> "${STUB_STATE}/release/dnsctl-linux-amd64"; update
check "update.sh with a bad dnsctl checksum changes nothing" "1.0.0 running" "$("${CASE}/bin/nothingdns" -version) $(state)"
new_case update_nostart; release 1; update; rc=$?
check "update.sh goes back when the new version does not start" "1.0.0 old running rc=1" "$("${CASE}/bin/nothingdns" -version) $(cat "${CASE}/bin/dnsctl") $(state) rc=${rc}"

# --- uninstall.sh: data.db is useless without its key (F1012)
new_case uninstall
echo 'nameserver 192.0.2.53' > "${CASE}/etc/keep.txt"
echo db > "${CASE}/data/data.db"
run uninstall.sh 'n=0; is_interactive() { true; }; read() { n=$((n+1)); if [ $n = 1 ]; then REPLY=y; else REPLY=n; fi; }; prompt_cleanup'
check "uninstall.sh keeps the key of the data it keeps" "1 0" "$(count 'encryption_key: "0101"' "${CASE}/etc/nothingdns.yaml") $(count nameserver "${CASE}/etc/keep.txt")"

# --- backup.sh and restore.sh (F996-F998)
new_case backup
export NOTHINGDNS_CONFIG_FILE="${CASE}/etc/nothingdns.yaml" NOTHINGDNS_ZONES_DIR="${CASE}/etc/zones" NOTHINGDNS_DATA_DIR="${CASE}/data"
chmod 0640 "${NOTHINGDNS_CONFIG_FILE}"
echo 'zone' > "${CASE}/shared.zone"
ln -s "${CASE}/shared.zone" "${CASE}/etc/zones/a.zone"
script() { PATH="${STUBS}:${PATH}" bash "${SRC}/scripts/$1" "${@:2}" > "${CASE}/out.txt" 2>&1; }
(umask 022; script backup.sh "${CASE}/backups")
archive="$(ls "${CASE}"/backups/*.tar.gz)"
check "backup.sh: only the owner can read the archive" "600 700" "$(stat -c %a "${archive}" "${CASE}/backups" | tr '\n' ' ' | sed 's/ $//')"
NOTHINGDNS_CONFIG_FILE="${CASE}/r/etc/nothingdns.yaml" NOTHINGDNS_ZONES_DIR="${CASE}/r/zones" NOTHINGDNS_DATA_DIR="${CASE}/r/data" script restore.sh "${archive}"
check "restore.sh accepts what backup.sh made of a linked zone file" zone "$(cat "${CASE}/r/zones/a.zone" 2>/dev/null)"
check "restore.sh keeps the mode of the config" 640 "$(stat -c %a "${CASE}/r/etc/nothingdns.yaml" 2>/dev/null)"

# --- health-check.sh: an error answer is not a working server (F1009)
new_case health
touch "${STUB_STATE}/running"
for answer in "" 192.0.2.1; do
    mkdir -p "${CASE}/dig"
    printf '#!/bin/bash\n[ -z "%s" ] || echo "%s"\n' "${answer}" "${answer}" > "${CASE}/dig/dig"; chmod +x "${CASE}/dig/dig"
    PATH="${CASE}/dig:${STUBS}:${PATH}" bash "${SRC}/scripts/health-check.sh" 127.0.0.1:8080 > "${CASE}/out.txt" 2>&1
    check "health-check.sh with the answer '${answer}'" "DNS Query: $([ -n "${answer}" ] && echo OK || echo FAIL)" "$(grep '^DNS Query' "${CASE}/out.txt")"
done

if [ "${FAILURES}" -gt 0 ]; then
    echo "${FAILURES} check(s) failed"
    exit 1
fi
echo "All installer checks passed"
