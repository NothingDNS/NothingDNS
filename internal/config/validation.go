package config

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/nothingdns/nothingdns/internal/auth"
	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/util"
)

// placeholderSecretTokens is the list of substrings that must never appear in a
// live secret field. They are the literal strings shipped (historically or now)
// in example configs under deploy/, docs/, and helm/. The match is
// placeholderSecretRE matches common placeholder/weak secret patterns.
// Covers: CHANGE-THIS, CHANGEME, placeholder, your-secret/password,
// insecure, default, replace-me, INSERT-YOUR, and common template markers.
var placeholderSecretRE = regexp.MustCompile(`(?i)(change.?this|changeme|placeholder|your.?secret|your.?password|insecure.?default|replace.?me|insert.?your|temp| dummy|default.?secret|example.?key)`)

// looksLikePlaceholderSecret returns the matched placeholder pattern if s
// contains a known placeholder substring (case-insensitive), or "" if it
// appears to be a real secret.
func looksLikePlaceholderSecret(s string) string {
	if s == "" {
		return ""
	}
	if placeholderSecretRE.MatchString(s) {
		return placeholderSecretRE.FindString(s)
	}
	return ""
}

func appendDurationValidation(errors []string, prefix, field, value string) []string {
	if value == "" {
		return errors
	}
	if _, err := time.ParseDuration(value); err != nil {
		return append(errors, fmt.Sprintf("%s: invalid %s %q: %v", prefix, field, value, err))
	}
	return errors
}

// appendPositiveDurationValidation is appendDurationValidation for fields
// whose runtime consumer breaks on a zero or negative value instead of
// falling back to a default (F187): a negative resolution.timeout expires
// every iterative query's context up front (all recursion SERVFAILs), a
// non-positive signature_validity signs RRSIGs that are already expired, a
// non-positive shutdown_timeout skips the graceful shutdown (F935), and
// a non-positive cookie secret_rotation rotates the secret on every reply so
// issued server cookies stop validating.
func appendPositiveDurationValidation(errors []string, prefix, field, value string) []string {
	if value == "" {
		return errors
	}
	d, err := time.ParseDuration(value)
	if err != nil {
		return append(errors, fmt.Sprintf("%s: invalid %s %q: %v", prefix, field, value, err))
	}
	if d <= 0 {
		return append(errors, fmt.Sprintf("%s: invalid %s %q: must be positive", prefix, field, value))
	}
	return errors
}

// secretHasMinEntropy returns an error if the secret is below 32 bytes or
// appears to be low-entropy (detectable via Shannon entropy heuristic).
// validateHex32 checks that name's value is exactly 64 hex chars
// (i.e. 32 bytes when decoded). Used by the L-6 at-rest encryption
// keys (storage.encryption_key, cluster.snapshot_encryption_key).
func validateHex32(name, value string) error {
	raw, err := hex.DecodeString(value)
	if err != nil {
		return fmt.Errorf("%s is not valid hex: %w", name, err)
	}
	if len(raw) != 32 {
		return fmt.Errorf("%s must decode to 32 bytes (got %d)", name, len(raw))
	}
	return nil
}

// validateClusterEncryptionKey applies the cluster runtime's key rules:
// the raw value must hex-decode (upper or lower case, no whitespace or
// other characters) to exactly 32 bytes, i.e. 64 hex characters.
func validateClusterEncryptionKey(value string) error {
	const want = "cluster.encryption_key must be exactly 64 hex characters (32 bytes; generate with `openssl rand -hex 32`)"
	// The decode error is not echoed: it quotes a character of the secret.
	raw, err := hex.DecodeString(value)
	if err != nil {
		return fmt.Errorf("%s: value is not hex-only or has an odd length (%d characters)", want, len(value))
	}
	if len(raw) != 32 {
		return fmt.Errorf("%s: decodes to %d bytes", want, len(raw))
	}
	return nil
}

func secretHasMinEntropy(name, secret string) error {
	if len(secret) < 32 {
		return fmt.Errorf("%s is too short: %d bytes (minimum 32)", name, len(secret))
	}
	// Shannon entropy: count character class frequencies
	var lower, upper, digit, other int
	for _, b := range secret {
		switch {
		case b >= 'a' && b <= 'z':
			lower++
		case b >= 'A' && b <= 'Z':
			upper++
		case b >= '0' && b <= '9':
			digit++
		default:
			other++
		}
	}
	n := float64(len(secret))
	// If all chars fall in 2 or fewer classes, it's likely patterned — flag it
	classes := 0
	if lower > 0 {
		classes++
	}
	if upper > 0 {
		classes++
	}
	if digit > 0 {
		classes++
	}
	if other > 0 {
		classes++
	}
	if classes <= 2 && int(n) > 0 {
		dominant := float64(max(lower, max(upper, max(digit, other))))
		if dominant/n > 0.85 {
			return fmt.Errorf("%s appears low-entropy (%.0f%% in one char class) — use a cryptographically random value", name, dominant/n*100)
		}
	}
	return nil
}

// validateSecrets refuses to start when a secret field still contains a known
// template placeholder (VULN-050). The failure mode being prevented: an
// operator copies deploy/production.yaml verbatim, the server hashes
// "UNIQUE-STRONG-PASSWORD" into a real bcrypt credential, and every copy of
// the deployment ships with the same trivially-guessable admin login. Env
// substitution runs before Validate(), so a correctly-set ${NOTHINGDNS_*}
// reference never trips this check — only a literal placeholder does.
func (c *Config) validateSecrets() []string {
	var errors []string

	if token := looksLikePlaceholderSecret(c.Server.HTTP.AuthToken); token != "" {
		errors = append(errors, fmt.Sprintf(
			"http.auth_token still contains placeholder %q — set it via ${NOTHINGDNS_AUTH_TOKEN} or replace with a real secret before starting",
			token))
	} else if c.Server.HTTP.AuthToken != "" {
		// Entropy check only applies when placeholder check passes (non-empty non-placeholder)
		if err := secretHasMinEntropy("http.auth_token", c.Server.HTTP.AuthToken); err != nil {
			errors = append(errors, err.Error())
		}
	}
	if token := looksLikePlaceholderSecret(c.Server.HTTP.AuthSecret); token != "" {
		errors = append(errors, fmt.Sprintf(
			"http.auth_secret still contains placeholder %q — set it via ${NOTHINGDNS_AUTH_SECRET} or replace with a real 32-byte random secret before starting",
			token))
	} else if c.Server.HTTP.AuthSecret != "" {
		// L-5: AuthSecret is the HMAC-SHA512 session-signing key — a
		// short / low-entropy value lets an attacker brute-force token
		// forgery. The placeholder branch above already short-circuits
		// the obvious "REPLACEME" mistakes; this branch catches the
		// less obvious "I picked a short word" mistake. Same gate the
		// auth_token block above uses.
		if err := secretHasMinEntropy("http.auth_secret", c.Server.HTTP.AuthSecret); err != nil {
			errors = append(errors, err.Error())
		}
	}
	if token := looksLikePlaceholderSecret(c.Metrics.AuthToken); token != "" {
		errors = append(errors, fmt.Sprintf(
			"metrics.auth_token still contains placeholder %q — set it via ${NOTHINGDNS_METRICS_AUTH_TOKEN} or replace with a real secret before starting",
			token))
	} else if c.Metrics.AuthToken != "" {
		if err := secretHasMinEntropy("metrics.auth_token", c.Metrics.AuthToken); err != nil {
			errors = append(errors, err.Error())
		}
	}
	for i, user := range c.Server.HTTP.Users {
		if token := looksLikePlaceholderSecret(user.Password); token != "" {
			errors = append(errors, fmt.Sprintf(
				"http.users[%d] (%q) password still contains placeholder %q — set it via an environment variable or replace with a real secret before starting",
				i, user.Username, token))
		}
	}

	// Validate cluster encryption key format and entropy. The gossip
	// (internal/cluster/cluster.go initGossip) and Raft RPC
	// (raft.NewClusterIntegration) runtimes hex.DecodeString the value
	// exactly as configured (no trimming) and require 32 bytes, so validate
	// the untrimmed value with the same rules (F602): a base64 or
	// wrong-length key must fail -validate-config, not node start.
	if c.Cluster.Enabled && c.Cluster.EncryptionKey != "" {
		if err := validateClusterEncryptionKey(c.Cluster.EncryptionKey); err != nil {
			errors = append(errors, err.Error())
		} else if err := secretHasMinEntropy("cluster.encryption_key", c.Cluster.EncryptionKey); err != nil {
			errors = append(errors, err.Error())
		}
	}

	// L-6: validate the new at-rest encryption keys. Both must be
	// 32-byte hex (64 hex chars) when set. Reject equal-to-other
	// keys to keep the gossip / KV / snapshot trust domains
	// separate; if one leaks, the blast radius stays bounded.
	storageEnc := strings.TrimSpace(c.Storage.EncryptionKey)
	if storageEnc != "" {
		if err := validateHex32("storage.encryption_key", storageEnc); err != nil {
			errors = append(errors, err.Error())
		}
	}
	snapEnc := strings.TrimSpace(c.Cluster.SnapshotEncryptionKey)
	if snapEnc != "" {
		if err := validateHex32("cluster.snapshot_encryption_key", snapEnc); err != nil {
			errors = append(errors, err.Error())
		}
	}
	gossipEnc := strings.TrimSpace(c.Cluster.EncryptionKey)
	if storageEnc != "" && storageEnc == gossipEnc {
		errors = append(errors, "storage.encryption_key must differ from cluster.encryption_key (key separation)")
	}
	if snapEnc != "" && snapEnc == gossipEnc {
		errors = append(errors, "cluster.snapshot_encryption_key must differ from cluster.encryption_key (key separation)")
	}
	if storageEnc != "" && snapEnc != "" && storageEnc == snapEnc {
		errors = append(errors, "storage.encryption_key must differ from cluster.snapshot_encryption_key (key separation)")
	}

	// Validate per-slave TSIG secrets
	for i, slave := range c.SlaveZones {
		if slave.TSIGSecret != "" {
			if err := secretHasMinEntropy(fmt.Sprintf("slave_zones[%d].tsig_secret", i), slave.TSIGSecret); err != nil {
				errors = append(errors, err.Error())
			}
		}
	}

	return errors
}

func (c *Config) validateHTTPUsers() []string {
	var errors []string
	if role := strings.ToLower(strings.TrimSpace(c.Server.HTTP.AuthTokenRole)); role != "" {
		if err := auth.ValidateRole(auth.Role(role)); err != nil {
			errors = append(errors, fmt.Sprintf("http.auth_token_role: %v", err))
		}
	}
	if strings.TrimSpace(c.Server.HTTP.TokenPersistencePath) != "" && strings.TrimSpace(c.Server.HTTP.AuthSecret) == "" {
		errors = append(errors, "http.token_persistence_path requires http.auth_secret so persisted sessions can be decrypted after restart")
	}
	if c.Server.HTTP.MaxSessionsPerUser < 0 {
		errors = append(errors, "http.max_sessions_per_user cannot be negative")
	}
	if c.Server.HTTP.APIRateLimit < 0 {
		errors = append(errors, "http.api_rate_limit cannot be negative")
	} else if c.Server.HTTP.APIRateLimit > 100000 {
		errors = append(errors, "http.api_rate_limit cannot exceed 100000")
	}
	if c.Server.HTTP.APIRateWindowSecs < 0 {
		errors = append(errors, "http.api_rate_window_secs cannot be negative")
	} else if c.Server.HTTP.APIRateWindowSecs > 3600 {
		errors = append(errors, "http.api_rate_window_secs cannot exceed 3600")
	}
	seen := make(map[string]int, len(c.Server.HTTP.Users))
	for i, user := range c.Server.HTTP.Users {
		prefix := fmt.Sprintf("http.users[%d]", i)
		if err := auth.ValidateUsername(user.Username); err != nil {
			errors = append(errors, fmt.Sprintf("%s.username: %v", prefix, err))
		} else if previous, ok := seen[user.Username]; ok {
			errors = append(errors, fmt.Sprintf("%s.username: duplicate username %q (already defined at http.users[%d])", prefix, user.Username, previous))
		} else {
			seen[user.Username] = i
		}
		if err := auth.ValidatePassword(user.Password); err != nil {
			errors = append(errors, fmt.Sprintf("%s.password: %v", prefix, err))
		}
		if err := auth.ValidateRole(auth.Role(user.Role)); err != nil {
			errors = append(errors, fmt.Sprintf("%s.role: %v", prefix, err))
		}
	}
	return errors
}

func (c *Config) validateServer() []string {
	var errors []string

	// Validate bind addresses
	if len(c.Server.Bind) == 0 && len(c.Server.TCPBind) == 0 && len(c.Server.UDPBind) == 0 {
		errors = append(errors, "server: at least one bind address must be specified")
	}

	// Validate port
	if c.Server.Port < 1 || c.Server.Port > 65535 {
		errors = append(errors, fmt.Sprintf("server: invalid port %d (must be 1-65535)", c.Server.Port))
	}

	// Validate TLS configuration
	if c.Server.TLS.Enabled {
		if c.Server.TLS.CertFile == "" {
			errors = append(errors, "server.tls: cert_file is required when TLS is enabled")
		}
		if c.Server.TLS.KeyFile == "" {
			errors = append(errors, "server.tls: key_file is required when TLS is enabled")
		}
	}

	// Validate HTTP TLS configuration for DoH
	if c.Server.HTTP.Enabled && c.Server.HTTP.DoHEnabled {
		if c.Server.HTTP.TLSCertFile == "" || c.Server.HTTP.TLSKeyFile == "" {
			errors = append(errors, "http: tls_cert_file and tls_key_file are required when DoH is enabled (DoH must use HTTPS)")
		}
	}
	if c.Server.HTTP.ODoHEnabled {
		errors = appendODoHSuiteValidation(errors, "http", "odoh_kem", "odoh_kdf", "odoh_aead",
			c.Server.HTTP.ODoHKEM, c.Server.HTTP.ODoHKDF, c.Server.HTTP.ODoHAEAD)
	}
	if c.Server.QUIC.Enabled {
		certFile, keyFile := effectiveQUICCertificate(c)
		if certFile == "" || keyFile == "" {
			errors = append(errors, "server.quic: cert_file and key_file are required when QUIC/DoQ is enabled (or configure server.tls cert_file/key_file for fallback)")
		}
	}
	if c.Server.XoT.Enabled {
		certFile, keyFile := effectiveXoTCertificate(c)
		if certFile == "" || keyFile == "" {
			errors = append(errors, "server.xot: cert_file and key_file are required when XoT is enabled (or configure server.tls cert_file/key_file for fallback)")
		}
		if c.Server.XoT.MinTLSVersion != 0 && c.Server.XoT.MinTLSVersion != 12 && c.Server.XoT.MinTLSVersion != 13 {
			errors = append(errors, fmt.Sprintf("server.xot: invalid min_tls_version %d (must be 12 or 13)", c.Server.XoT.MinTLSVersion))
		}
		if c.Server.TLS.Enabled && effectiveTLSBind(c.Server.TLS.Bind) == effectiveTLSBind(c.Server.XoT.Bind) {
			errors = append(errors, "server.xot.bind conflicts with server.tls.bind; DoT and XoT require distinct TCP listen addresses")
		}
	}

	// Validate worker counts
	if c.Server.UDPListeners < 0 || c.Server.UDPListeners > 64 {
		errors = append(errors, "server: udp_listeners must be between 0 and 64")
	}
	if c.Server.UDPWorkers < 0 {
		errors = append(errors, "server: udp_workers cannot be negative")
	}
	if c.Server.TCPWorkers < 0 {
		errors = append(errors, "server: tcp_workers cannot be negative")
	}
	errors = appendPositiveDurationValidation(errors, "server", "shutdown_timeout", c.ShutdownTimeout)

	return errors
}

func effectiveTLSBind(bind string) string {
	if strings.TrimSpace(bind) == "" {
		return ":853"
	}
	return strings.TrimSpace(bind)
}

func effectiveQUICCertificate(c *Config) (string, string) {
	certFile := c.Server.QUIC.CertFile
	keyFile := c.Server.QUIC.KeyFile
	if certFile == "" && c.Server.TLS.CertFile != "" {
		certFile = c.Server.TLS.CertFile
		keyFile = c.Server.TLS.KeyFile
	}
	return certFile, keyFile
}

func effectiveXoTCertificate(c *Config) (string, string) {
	certFile := c.Server.XoT.CertFile
	keyFile := c.Server.XoT.KeyFile
	if certFile == "" && c.Server.TLS.CertFile != "" {
		certFile = c.Server.TLS.CertFile
		keyFile = c.Server.TLS.KeyFile
	}
	return certFile, keyFile
}

func (c *Config) validateCookie() []string {
	var errors []string

	errors = appendPositiveDurationValidation(errors, "cookie", "secret_rotation", c.Cookie.SecretRotation)

	return errors
}

func (c *Config) validateDSO() []string {
	var errors []string

	errors = appendDurationValidation(errors, "dso", "session_timeout", c.DSO.SessionTimeout)
	errors = appendDurationValidation(errors, "dso", "heartbeat_interval", c.DSO.HeartbeatInterval)
	if c.DSO.MaxSessions < 0 {
		errors = append(errors, "dso: max_sessions cannot be negative")
	}

	return errors
}

func (c *Config) validateExtensions() []string {
	var errors []string

	if c.MDNS.Enabled {
		ip := net.ParseIP(c.MDNS.MulticastIP)
		if ip == nil {
			errors = append(errors, fmt.Sprintf("mdns: multicast_ip %q must be a valid IP address", c.MDNS.MulticastIP))
		} else if ip.To4() == nil || !ip.IsMulticast() {
			errors = append(errors, fmt.Sprintf("mdns: multicast_ip %q must be an IPv4 multicast address", c.MDNS.MulticastIP))
		}
		if c.MDNS.Port < 1 || c.MDNS.Port > 65535 {
			errors = append(errors, fmt.Sprintf("mdns: invalid port %d (must be 1-65535)", c.MDNS.Port))
		}
	}

	if c.ODoH.Enabled {
		// The suite validation runs whenever ODoH is enabled: a KEM/KDF/AEAD
		// the odoh runtime rejects produces an unusable ObliviousDoHConfigs
		// regardless of whether a target URL is configured.
		errors = appendODoHSuiteValidation(errors, "odoh", "kem", "kdf", "aead",
			c.ODoH.KEM, c.ODoH.KDF, c.ODoH.AEAD)
		errors = appendURLValidation(errors, "odoh", "target_url", c.ODoH.TargetURL)
		errors = appendURLValidation(errors, "odoh", "proxy_url", c.ODoH.ProxyURL)
	}

	if c.Catalog.Enabled {
		errors = append(errors, "catalog: enabled but catalog zones are not wired into the daemon runtime")
	}
	if c.YANG.Enabled {
		errors = append(errors, "yang: enabled but YANG services are not wired into the daemon runtime")
	}

	return errors
}

func appendURLValidation(errors []string, prefix, field, value string) []string {
	if value == "" {
		return errors
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return append(errors, fmt.Sprintf("%s: invalid %s %q", prefix, field, value))
	}
	if parsed.Scheme != "https" {
		return append(errors, fmt.Sprintf("%s: invalid %s %q: scheme must be https", prefix, field, value))
	}
	return errors
}

func appendODoHSuiteValidation(errors []string, prefix, kemField, kdfField, aeadField string, kem, kdf, aead int) []string {
	if !isValidODoHKEM(kem) {
		errors = append(errors, fmt.Sprintf("%s: unsupported %s %d", prefix, kemField, kem))
	}
	if !isValidODoHKDF(kdf) {
		errors = append(errors, fmt.Sprintf("%s: unsupported %s %d", prefix, kdfField, kdf))
	}
	if !isValidODoHAEAD(aead) {
		errors = append(errors, fmt.Sprintf("%s: unsupported %s %d", prefix, aeadField, aead))
	}
	return errors
}

func isValidODoHKEM(kem int) bool {
	// 0x0020 (32) = DHKEM(X25519, HKDF-SHA256) — the only KEM the odoh
	// runtime implements (internal/odoh parseConfigContents rejects the
	// rest with "odoh: unsupported suite"). The former value 4 matched no
	// HPKE KEM and made the runtime-implemented suite unconfigurable.
	return kem == 32
}

func isValidODoHKDF(kdf int) bool {
	return kdf == 1
}

// isValidODoHAEAD accepts the RFC 9180 AEAD ids the odoh runtime
// implements: 1 = AES-128-GCM, 2 = AES-256-GCM.
func isValidODoHAEAD(aead int) bool {
	return aead == 1 || aead == 2
}

func (c *Config) validateResolution() []string {
	var errors []string

	if c.Resolution.MaxDepth < 0 {
		errors = append(errors, "resolution: max_depth cannot be negative")
	}
	if c.Resolution.EDNS0BufferSize < 0 || c.Resolution.EDNS0BufferSize > 65535 {
		errors = append(errors, fmt.Sprintf("resolution: edns0_buffer_size %d must be between 0-65535", c.Resolution.EDNS0BufferSize))
	}
	errors = appendPositiveDurationValidation(errors, "resolution", "timeout", c.Resolution.Timeout)
	if c.Resolution.Recursive && c.Resolution.RootHints != "" {
		if _, err := os.Stat(c.Resolution.RootHints); err != nil {
			errors = append(errors, fmt.Sprintf("resolution: root_hints %q is not accessible: %v", c.Resolution.RootHints, err))
		}
	}

	return errors
}

func (c *Config) validateUpstream() []string {
	var errors []string

	// Validate strategy
	validStrategies := map[string]bool{"random": true, "round_robin": true, "fastest": true}
	if !validStrategies[c.Upstream.Strategy] {
		errors = append(errors, fmt.Sprintf("upstream: invalid strategy '%s' (must be random, round_robin, or fastest)", c.Upstream.Strategy))
	}

	errors = appendDurationValidation(errors, "upstream", "health_check", c.Upstream.HealthCheck)
	errors = appendDurationValidation(errors, "upstream", "failover_timeout", c.Upstream.FailoverTimeout)

	// Validate servers (only if no anycast groups configured)
	if len(c.Upstream.Servers) == 0 && len(c.Upstream.AnycastGroups) == 0 {
		errors = append(errors, "upstream: at least one server or anycast group must be specified")
	}

	for _, server := range c.Upstream.Servers {
		if !isValidServerAddress(server) {
			errors = append(errors, fmt.Sprintf("upstream: invalid server address '%s'", server))
		}
	}

	// Validate anycast groups
	for i, group := range c.Upstream.AnycastGroups {
		prefix := fmt.Sprintf("upstream.anycast_groups[%d]", i)

		if group.AnycastIP == "" {
			errors = append(errors, fmt.Sprintf("%s: anycast_ip is required", prefix))
		} else if !isValidIP(group.AnycastIP) {
			errors = append(errors, fmt.Sprintf("%s: anycast_ip '%s' must be a valid IP address", prefix, group.AnycastIP))
		}

		errors = appendDurationValidation(errors, prefix, "health_check", group.HealthCheck)

		if len(group.Backends) == 0 {
			errors = append(errors, fmt.Sprintf("%s: at least one backend must be specified", prefix))
		}

		for j, backend := range group.Backends {
			backendPrefix := fmt.Sprintf("%s.backends[%d]", prefix, j)

			if backend.PhysicalIP == "" {
				errors = append(errors, fmt.Sprintf("%s: physical_ip is required", backendPrefix))
			} else if !isValidIP(backend.PhysicalIP) {
				errors = append(errors, fmt.Sprintf("%s: physical_ip '%s' must be a valid IP address", backendPrefix, backend.PhysicalIP))
			}

			if backend.Port < 1 || backend.Port > 65535 {
				errors = append(errors, fmt.Sprintf("%s: port %d must be between 1-65535", backendPrefix, backend.Port))
			}

			if backend.Weight < 0 || backend.Weight > 100 {
				errors = append(errors, fmt.Sprintf("%s: weight %d must be between 0-100", backendPrefix, backend.Weight))
			}
		}
	}

	// Validate topology
	if c.Upstream.Topology.Weight < 0 || c.Upstream.Topology.Weight > 100 {
		errors = append(errors, fmt.Sprintf("upstream.topology: weight %d must be between 0-100", c.Upstream.Topology.Weight))
	}

	return errors
}

func (c *Config) validateCache() []string {
	var errors []string

	if !c.Cache.Enabled {
		return errors
	}

	// Validate size
	if c.Cache.Size < 1 {
		errors = append(errors, "cache: size must be at least 1")
	}

	// Validate TTLs
	if c.Cache.MinTTL < 0 {
		errors = append(errors, "cache: min_ttl cannot be negative")
	}
	if c.Cache.MaxTTL < 0 {
		errors = append(errors, "cache: max_ttl cannot be negative")
	}
	if c.Cache.DefaultTTL < 0 {
		errors = append(errors, "cache: default_ttl cannot be negative")
	}
	if c.Cache.MinTTL > c.Cache.MaxTTL {
		errors = append(errors, fmt.Sprintf("cache: min_ttl (%d) cannot be greater than max_ttl (%d)", c.Cache.MinTTL, c.Cache.MaxTTL))
	}
	if c.Cache.DefaultTTL < c.Cache.MinTTL || c.Cache.DefaultTTL > c.Cache.MaxTTL {
		errors = append(errors, fmt.Sprintf("cache: default_ttl (%d) must be between min_ttl (%d) and max_ttl (%d)",
			c.Cache.DefaultTTL, c.Cache.MinTTL, c.Cache.MaxTTL))
	}
	if c.Cache.NegativeTTL < 0 {
		errors = append(errors, "cache: negative_ttl cannot be negative")
	}
	if c.Cache.StaleGraceSecs < 0 {
		errors = append(errors, "cache: stale_grace_secs cannot be negative")
	}

	// Validate prefetch threshold
	if c.Cache.Prefetch && c.Cache.PrefetchThreshold < 1 {
		errors = append(errors, "cache: prefetch_threshold must be at least 1")
	}

	return errors
}

func (c *Config) validateLogging() []string {
	var errors []string

	// Validate log level
	validLevels := map[string]bool{"debug": true, "info": true, "warn": true, "error": true, "fatal": true}
	if !validLevels[c.Logging.Level] {
		errors = append(errors, fmt.Sprintf("logging: invalid level '%s' (must be debug, info, warn, error, or fatal)", c.Logging.Level))
	}

	// Validate format
	validFormats := map[string]bool{"json": true, "text": true}
	if !validFormats[c.Logging.Format] {
		errors = append(errors, fmt.Sprintf("logging: invalid format '%s' (must be json or text)", c.Logging.Format))
	}

	switch out := c.Logging.Output; {
	case out == "" || out == "stdout" || out == "stderr":
	case !filepath.IsAbs(out):
		errors = append(errors, fmt.Sprintf("logging: invalid output '%s' (must be stdout, stderr or an absolute file path)", out))
	}
	if f := c.Logging.QueryLogFile; f != "" && !filepath.IsAbs(f) {
		errors = append(errors, fmt.Sprintf("logging: query_log_file '%s' must be an absolute path", f))
	}

	return errors
}

func (c *Config) validateMetrics() []string {
	var errors []string

	if b := strings.TrimSpace(c.Metrics.PprofBind); b != "" {
		host, port, err := net.SplitHostPort(b)
		switch {
		case err != nil || port == "":
			errors = append(errors, fmt.Sprintf("metrics: pprof_bind %q must be host:port (e.g. 127.0.0.1:6060)", b))
		case host == "" || isPublicListenAddress(b):
			errors = append(errors, fmt.Sprintf("metrics: pprof_bind %q must be a loopback address (pprof is unauthenticated)", b))
		}
	}

	if !c.Metrics.Enabled {
		return errors
	}

	// Validate bind address
	if c.Metrics.Bind == "" {
		errors = append(errors, "metrics: bind address cannot be empty when enabled")
	}

	// Validate path
	if c.Metrics.Path == "" {
		errors = append(errors, "metrics: path cannot be empty")
	}
	if !strings.HasPrefix(c.Metrics.Path, "/") {
		errors = append(errors, fmt.Sprintf("metrics: path '%s' must start with /", c.Metrics.Path))
	}
	if c.Metrics.Path == "/health" {
		errors = append(errors, "metrics: path '/health' conflicts with the health endpoint")
	}
	// Mirrors the runtime check in metrics.Start, so -validate-config catches
	// a config the server would refuse to start with.
	if isPublicListenAddress(c.Metrics.Bind) && strings.TrimSpace(c.Metrics.AuthToken) == "" {
		errors = append(errors, fmt.Sprintf("metrics: auth_token is required when bind %q is not loopback (use e.g. 127.0.0.1:9153 or set auth_token)", c.Metrics.Bind))
	}
	return errors
}

func (c *Config) validateDNSSEC() []string {
	var errors []string

	// Signing does not depend on dnssec.enabled, which is validation of other
	// servers' answers: an authoritative-only server signs with it off. Its
	// settings were not checked then, and "30d" silently meant the default
	// signature validity (F974).
	if c.DNSSEC.Signing.Enabled {
		if len(c.DNSSEC.Signing.Keys) == 0 {
			errors = append(errors, "dnssec.signing: at least one key must be specified when signing is enabled")
		}

		validKeyTypes := map[string]bool{"ksk": true, "zsk": true}
		for i, key := range c.DNSSEC.Signing.Keys {
			prefix := fmt.Sprintf("dnssec.signing.keys[%d]", i)
			if key.PrivateKey == "" {
				errors = append(errors, fmt.Sprintf("%s: private_key is required", prefix))
			}
			if key.Type != "" && !validKeyTypes[key.Type] {
				errors = append(errors, fmt.Sprintf("%s: invalid type '%s' (must be ksk or zsk)", prefix, key.Type))
			}
			if key.Algorithm != 0 && c.DNSSEC.Enabled { // else the signer refuses it (F1019)
				validAlgorithms := map[uint8]bool{5: true, 8: true, 10: true, 13: true, 14: true, 15: true}
				if !validAlgorithms[key.Algorithm] {
					errors = append(errors, fmt.Sprintf("%s: unsupported algorithm %d", prefix, key.Algorithm))
				}
			}
		}

		// signature_validity is parsed with time.ParseDuration at signing
		// time (main.go loadZoneSigner), which silently keeps the default
		// validity on error — Go durations reject the natural "30d" idiom,
		// so the typo would change DNSSEC signature lifetimes without any
		// warning. Gate it here, at load.
		errors = appendPositiveDurationValidation(errors, "dnssec.signing", "signature_validity", c.DNSSEC.Signing.SignatureValidity)

		// F516: RFC 9276 §3.1/§3.2 — validators may treat NSEC3 with more
		// than 150 iterations as insecure or bogus, and the server's online
		// NSEC3 hashing refuses them, so every negative answer would go out
		// without a proof. 0 is the recommended value.
		if n := c.DNSSEC.Signing.NSEC3; n != nil && n.Iterations > MaxNSEC3Iterations {
			errors = append(errors, fmt.Sprintf("dnssec.signing.nsec3.iterations: %d exceeds the maximum of %d (RFC 9276; 0 is recommended)", n.Iterations, MaxNSEC3Iterations))
		}
	}

	return errors
}

func (c *Config) validateACL() []string {
	var errors []string

	for _, entry := range c.AllowRecursion {
		e := strings.TrimSpace(entry)
		if net.ParseIP(e) == nil && !isValidCIDR(e) {
			errors = append(errors, fmt.Sprintf("allow_recursion: invalid IP or CIDR '%s'", entry))
		}
	}

	validActions := map[string]bool{"allow": true, "deny": true, "redirect": true}

	for i, rule := range c.ACL {
		prefix := fmt.Sprintf("acl[%d]", i)

		// Validate action
		if !validActions[rule.Action] {
			errors = append(errors, fmt.Sprintf("%s: invalid action '%s' (must be allow, deny, or redirect)", prefix, rule.Action))
		}

		// Validate redirect for redirect action. The server answers with a
		// CNAME to the target, so it must be a domain name.
		if rule.Action == "redirect" {
			target := strings.TrimSpace(rule.Redirect)
			switch {
			case target == "":
				errors = append(errors, fmt.Sprintf("%s: redirect target is required when action is 'redirect'", prefix))
			case net.ParseIP(strings.TrimSuffix(target, ".")) != nil:
				errors = append(errors, fmt.Sprintf("%s: redirect target '%s' must be a domain name, not an IP address", prefix, target))
			}
		}

		// Validate networks (CIDR or single IP)
		for _, network := range rule.Networks {
			n := strings.TrimSpace(network)
			if net.ParseIP(n) == nil && !isValidCIDR(n) {
				errors = append(errors, fmt.Sprintf("%s: invalid network '%s' (must be a CIDR or IP address)", prefix, network))
			}
		}

		// Validate query types
		for _, qt := range rule.Types {
			if !isValidQueryType(qt) {
				errors = append(errors, fmt.Sprintf("%s: invalid query type '%s'", prefix, qt))
			}
		}
	}

	return errors
}

// warnACLAllowOnlyANY flags `allow` rules narrowed to QTYPE ANY and nothing
// else, which allow nothing in practice.
//
// `types` filters a rule by query type, and "ANY" is QTYPE 255 — not a
// wildcard. A rule carrying it matches no A/AAAA query, so every ordinary
// query falls through to the default, and with recursion enabled that default
// is deny. The server then refuses exactly the clients the rule was written to
// admit, with no other signal that anything is wrong.
//
// This is easy to write by accident — the shipped example and three of the
// docs showed the pattern — and it is not an error: a `deny` rule scoped to
// ANY is a legitimate anti-amplification measure, so only `allow` is flagged.
//
// Called from the load path rather than Validate(), which is invoked more than
// once per run and must stay free of side effects.
func (c *Config) warnACLAllowOnlyANY() {
	for i, rule := range c.ACL {
		if len(rule.Types) == 0 || !strings.EqualFold(rule.Action, "allow") {
			continue
		}
		onlyANY := true
		for _, qt := range rule.Types {
			if !strings.EqualFold(qt, "ANY") {
				onlyANY = false
				break
			}
		}
		if onlyANY {
			util.Warnf("config: acl[%d] (%q) allows only QTYPE ANY — \"ANY\" is query type 255, "+
				"not a wildcard, so this rule matches no ordinary query and its networks stay "+
				"denied. Omit `types` to allow every query type.", i, rule.Name)
		}
	}
}

func (c *Config) validateBlocklist() []string {
	var errors []string

	if !c.Blocklist.Enabled {
		return errors
	}

	// Validate blocklist files exist
	for _, file := range c.Blocklist.Files {
		if file == "" {
			errors = append(errors, "blocklist: file path cannot be empty")
			continue
		}
		if _, err := os.Stat(file); os.IsNotExist(err) {
			errors = append(errors, fmt.Sprintf("blocklist: file '%s' does not exist", file))
		}
	}

	return errors
}

func (c *Config) validateRPZ() []string {
	var errors []string

	if !c.RPZ.Enabled {
		return errors
	}

	for _, file := range c.RPZ.Files {
		if file == "" {
			errors = append(errors, "rpz: file path cannot be empty")
			continue
		}
		if _, err := os.Stat(file); os.IsNotExist(err) {
			errors = append(errors, fmt.Sprintf("rpz: file '%s' does not exist", file))
		}
	}
	for _, pz := range c.RPZ.Zones {
		if pz.File == "" {
			errors = append(errors, "rpz: zone file path cannot be empty")
			continue
		}
		if _, err := os.Stat(pz.File); os.IsNotExist(err) {
			errors = append(errors, fmt.Sprintf("rpz: zone file '%s' does not exist", pz.File))
		}
	}

	return errors
}

func (c *Config) validateGeoDNS() []string {
	var errors []string

	if !c.GeoDNS.Enabled {
		return errors
	}

	mmdbFile := strings.TrimSpace(c.GeoDNS.MMDBFile)
	if mmdbFile != "" {
		info, err := os.Stat(mmdbFile)
		if err != nil {
			errors = append(errors, fmt.Sprintf("geodns.mmdb_file: cannot access '%s': %v", mmdbFile, err))
		} else if info.IsDir() {
			errors = append(errors, fmt.Sprintf("geodns.mmdb_file: '%s' must be a file, not a directory", mmdbFile))
		}
	}

	return errors
}

func (c *Config) validateDNS64() []string {
	var errors []string

	if !c.DNS64.Enabled {
		return errors
	}

	if c.DNS64.PrefixLen != 0 && !isValidDNS64PrefixLength(c.DNS64.PrefixLen) {
		errors = append(errors, fmt.Sprintf("dns64: invalid prefix_len %d (must be one of 32, 40, 48, 56, 64, 96)", c.DNS64.PrefixLen))
	}
	if prefix := strings.TrimSpace(c.DNS64.Prefix); prefix != "" {
		ip := net.ParseIP(prefix)
		if ip == nil {
			errors = append(errors, fmt.Sprintf("dns64: invalid prefix %q", prefix))
		} else if ip.To4() != nil {
			errors = append(errors, fmt.Sprintf("dns64: prefix %q must be IPv6", prefix))
		}
	}
	for _, cidr := range c.DNS64.ExcludeNets {
		if !isValidCIDR(cidr) {
			errors = append(errors, fmt.Sprintf("dns64.exclude_nets: invalid CIDR '%s'", cidr))
		}
	}

	return errors
}

func isValidDNS64PrefixLength(prefixLen int) bool {
	switch prefixLen {
	case 32, 40, 48, 56, 64, 96:
		return true
	default:
		return false
	}
}

func (c *Config) validateCluster() []string {
	var errors []string

	if !c.Cluster.Enabled {
		return errors
	}

	// Validate gossip port
	if c.Cluster.GossipPort < 1 || c.Cluster.GossipPort > 65535 {
		errors = append(errors, fmt.Sprintf("cluster: invalid gossip_port %d (must be 1-65535)", c.Cluster.GossipPort))
	}

	// What the cluster refuses at start (F990).
	switch c.Cluster.ConsensusMode {
	case "raft":
		if len(c.Cluster.Peers) == 0 {
			errors = append(errors, "cluster: consensus_mode raft (the default) requires peers")
		}
		if c.Cluster.EncryptionKey == "" && !c.Cluster.AllowInsecureCluster {
			errors = append(errors, "cluster: encryption_key is required for consensus_mode raft (or allow_insecure: true for development)")
		}
	case "swim", "":
		if c.Cluster.EncryptionKey == "" && !c.Cluster.AllowInsecureCluster {
			errors = append(errors, "cluster: encryption_key is required for consensus_mode swim (or allow_insecure: true for development)")
		}
	default:
		errors = append(errors, fmt.Sprintf("cluster: invalid consensus_mode %q (must be raft or swim)", c.Cluster.ConsensusMode))
	}

	// Validate weight
	if c.Cluster.Weight < 0 {
		errors = append(errors, "cluster: weight cannot be negative")
	}

	// Validate RPC TLS configuration
	if c.Cluster.RPC.Enabled {
		if c.Cluster.RPC.TLSCertFile == "" {
			errors = append(errors, "cluster.rpc: tls_cert_file is required when TLS is enabled")
		}
		if c.Cluster.RPC.TLSKeyFile == "" {
			errors = append(errors, "cluster.rpc: tls_key_file is required when TLS is enabled")
		}
		// Without a cluster CA the listener keeps ClientAuth=NoClientCert (any
		// host that can dial the RPC port can speak Raft consensus) and peer
		// dials fall back to the system trust store, where a public-CA
		// certificate whose SAN matches a peer address can impersonate that
		// peer — the exact vector NewTLSConfig's comment documents. Deny at
		// load, like the XoT surface's deny-by-default contract.
		if c.Cluster.RPC.TLSCACertFile == "" {
			errors = append(errors, "cluster.rpc: tls_ca_cert_file is required when TLS is enabled: without a cluster CA, inbound Raft RPC accepts unauthenticated clients and outbound peer dials trust the system CA store (peer impersonation)")
		}
		if c.Cluster.RPC.MinTLSVersion != 0 && c.Cluster.RPC.MinTLSVersion != 12 && c.Cluster.RPC.MinTLSVersion != 13 {
			errors = append(errors, fmt.Sprintf("cluster.rpc: invalid min_tls_version %d (must be 12 or 13)", c.Cluster.RPC.MinTLSVersion))
		}
	}

	if a := c.Cluster.DNSAdvertiseAddr; a != "" {
		if err := ValidateDNSAdvertiseAddr(a); err != nil {
			errors = append(errors, fmt.Sprintf("cluster: invalid dns_advertise_addr '%s': %v", a, err))
		}
	}

	// forward_updates (F569): followers forward UPDATEs to the leader's
	// advertised DNS address, so a node that enables it must advertise one.
	if c.Cluster.ForwardUpdates && (c.Cluster.ConsensusMode == "" || c.Cluster.ConsensusMode == "raft") && !c.hasAdvertisableDNSAddr() {
		errors = append(errors, "cluster: forward_updates requires an advertised DNS address: set cluster.dns_advertise_addr (server.tcp_bind/bind has no concrete, non-wildcard address)")
	}

	// Validate seed nodes format
	for _, seed := range c.Cluster.SeedNodes {
		if seed == "" {
			errors = append(errors, "cluster: seed node cannot be empty")
			continue
		}
		// Seed nodes should be host:port format
		host, port, err := net.SplitHostPort(seed)
		if err != nil {
			errors = append(errors, fmt.Sprintf("cluster: invalid seed node '%s' (expected host:port format)", seed))
			continue
		}
		if host == "" {
			errors = append(errors, fmt.Sprintf("cluster: seed node '%s' has empty host", seed))
		}
		if portNum, err := strconv.Atoi(port); err != nil || portNum < 1 || portNum > 65535 {
			errors = append(errors, fmt.Sprintf("cluster: seed node '%s' has invalid port", seed))
		}
	}

	return errors
}

func (c *Config) validateSlaveZones() []string {
	var errors []string
	slaveSecrets := make(map[string][]byte)

	for i, slave := range c.SlaveZones {
		prefix := fmt.Sprintf("slave_zones[%d]", i)

		// Validate zone name
		if slave.ZoneName == "" {
			errors = append(errors, fmt.Sprintf("%s: zone_name is required", prefix))
		}

		// Validate masters
		if len(slave.Masters) == 0 {
			errors = append(errors, fmt.Sprintf("%s: at least one master server must be specified", prefix))
		}
		for _, master := range slave.Masters {
			if !isValidServerAddress(master) {
				errors = append(errors, fmt.Sprintf("%s: invalid master address '%s'", prefix, master))
			}
		}

		// Validate transfer type
		if slave.TransferType != "" && slave.TransferType != "ixfr" && slave.TransferType != "axfr" {
			errors = append(errors, fmt.Sprintf("%s: invalid transfer_type '%s' (must be 'ixfr' or 'axfr')", prefix, slave.TransferType))
		}

		// Validate max retries
		if slave.MaxRetries < 0 {
			errors = append(errors, fmt.Sprintf("%s: max_retries cannot be negative", prefix))
		}
		errors = appendDurationValidation(errors, prefix, "timeout", slave.Timeout)
		errors = appendDurationValidation(errors, prefix, "retry_interval", slave.RetryInterval)

		if (slave.TSIGKeyName == "") != (slave.TSIGSecret == "") {
			errors = append(errors, fmt.Sprintf("%s: tsig_key_name and tsig_secret must be set together", prefix))
		} else if slave.TSIGSecret != "" {
			secret, err := base64.StdEncoding.DecodeString(slave.TSIGSecret)
			if err != nil {
				errors = append(errors, fmt.Sprintf("%s.tsig_secret is not valid base64: %v", prefix, err))
			}
			// F503: key names are compared in canonical form; the slave key
			// store holds one secret per name, so a name reused with a
			// different secret would leave the later zone signing with the
			// wrong secret.
			if !validTSIGKeyName(slave.TSIGKeyName) {
				errors = append(errors, fmt.Sprintf("%s: invalid tsig_key_name '%s'", prefix, slave.TSIGKeyName))
			} else if err == nil {
				canon := canonicalTSIGKeyName(slave.TSIGKeyName)
				if prev, ok := slaveSecrets[canon]; ok && !bytes.Equal(prev, secret) {
					errors = append(errors, fmt.Sprintf("%s: tsig_key_name '%s' is configured with a different tsig_secret in another slave zone", prefix, slave.TSIGKeyName))
				} else if !ok {
					slaveSecrets[canon] = secret
				}
			}
		}
	}

	return errors
}

func (c *Config) validateTransfer() []string {
	var errors []string

	for _, cidr := range c.Transfer.AllowList {
		if !isValidCIDR(cidr) {
			errors = append(errors, fmt.Sprintf("transfer.allow_list: invalid CIDR '%s'", cidr))
		}
	}

	seen := make(map[string]bool)
	for i, key := range c.Transfer.TSIGKeys {
		prefix := fmt.Sprintf("transfer.tsig_keys[%d]", i)
		name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(key.Name), "."))
		if name == "" {
			errors = append(errors, prefix+": name is required")
		} else if !validTSIGKeyName(key.Name) {
			errors = append(errors, fmt.Sprintf("%s: invalid key name '%s'", prefix, key.Name))
		} else if seen[name] {
			errors = append(errors, fmt.Sprintf("%s: duplicate key name %q", prefix, key.Name))
		}
		seen[name] = true
		if !isTransferTSIGAlgorithm(key.Algorithm) {
			errors = append(errors, fmt.Sprintf("%s: unsupported algorithm %q (use hmac-sha1, hmac-sha224, hmac-sha256, hmac-sha384 or hmac-sha512)", prefix, key.Algorithm))
		}
		if err := validateTSIGSecret(prefix+".secret", key.Secret); err != nil {
			errors = append(errors, err.Error())
		}
		for _, cidr := range key.AllowedCIDRs {
			if !isValidCIDR(cidr) {
				errors = append(errors, fmt.Sprintf("%s.allowed_cidrs: invalid CIDR '%s'", prefix, cidr))
			}
		}
		// F452: allow_update entries are exact zone origins.
		seenZone := make(map[string]bool)
		for _, z := range key.AllowUpdate {
			zn := strings.ToLower(strings.TrimSpace(z))
			if zn == "" {
				errors = append(errors, prefix+".allow_update: empty zone name")
				continue
			}
			if strings.HasPrefix(zn, "*") {
				errors = append(errors, fmt.Sprintf("%s.allow_update: '%s' must be an exact zone name, not a wildcard", prefix, z))
				continue
			}
			if _, err := protocol.ParseName(zn); err != nil || strings.Contains(strings.TrimSuffix(zn, "."), "..") || strings.ContainsAny(zn, " \t/@") {
				errors = append(errors, fmt.Sprintf("%s.allow_update: invalid zone name '%s'", prefix, z))
				continue
			}
			if !strings.HasSuffix(zn, ".") {
				zn += "."
			}
			if seenZone[zn] {
				errors = append(errors, fmt.Sprintf("%s.allow_update: duplicate zone '%s'", prefix, z))
			}
			seenZone[zn] = true
		}
	}

	// F547: NOTIFY targets are literal IP:port endpoints (no name
	// resolution on the zone-change path); notify_key must name a key.
	seenTarget := make(map[string]bool)
	for _, target := range c.Transfer.AlsoNotify {
		host, port, err := net.SplitHostPort(strings.TrimSpace(target))
		if err != nil || net.ParseIP(host) == nil {
			errors = append(errors, fmt.Sprintf("transfer.also_notify: '%s' must be IP:port (e.g. 192.0.2.2:53 or [2001:db8::2]:53)", target))
			continue
		}
		if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
			errors = append(errors, fmt.Sprintf("transfer.also_notify: '%s' has an invalid port", target))
			continue
		}
		norm := net.JoinHostPort(net.ParseIP(host).String(), port)
		if seenTarget[norm] {
			errors = append(errors, fmt.Sprintf("transfer.also_notify: duplicate target '%s'", target))
		}
		seenTarget[norm] = true
	}
	if c.Transfer.NotifyKey != "" {
		want := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(c.Transfer.NotifyKey), "."))
		found := false
		for _, key := range c.Transfer.TSIGKeys {
			if strings.ToLower(strings.TrimSuffix(strings.TrimSpace(key.Name), ".")) == want {
				found = true
				break
			}
		}
		if !found {
			errors = append(errors, fmt.Sprintf("transfer.notify_key: '%s' does not name a transfer.tsig_keys entry", c.Transfer.NotifyKey))
		}
	}

	return errors
}

// canonicalTSIGKeyName is the canonical TSIG key name (lower-case,
// absolute), the form internal/transfer's KeyStore matches on (F503).
func canonicalTSIGKeyName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	return name
}

// validTSIGKeyName reports whether name can be put on the wire as a TSIG
// key name: a non-root domain name without empty labels or whitespace.
func validTSIGKeyName(name string) bool {
	n := strings.TrimSpace(name)
	if n == "" || n == "." || strings.ContainsAny(n, " \t/@") || strings.Contains(strings.TrimSuffix(n, "."), "..") || strings.HasPrefix(n, ".") {
		return false
	}
	_, err := protocol.ParseName(n)
	return err == nil
}

// isTransferTSIGAlgorithm reports a TSIG algorithm internal/transfer supports.
func isTransferTSIGAlgorithm(alg string) bool {
	switch strings.ToLower(strings.TrimSuffix(alg, ".")) {
	case "hmac-sha1", "hmac-sha224", "hmac-sha256", "hmac-sha384", "hmac-sha512":
		return true
	}
	return false
}

// validateTSIGSecret checks a base64 TSIG secret (BIND/tsig-keygen format),
// the encoding the transfer manager decodes.
func validateTSIGSecret(name, secret string) error {
	if token := looksLikePlaceholderSecret(secret); token != "" {
		return fmt.Errorf("%s still contains placeholder %q", name, token)
	}
	raw, err := base64.StdEncoding.DecodeString(secret)
	if err != nil {
		return fmt.Errorf("%s is not valid base64: %w", name, err)
	}
	if len(raw) < 16 {
		return fmt.Errorf("%s must decode to at least 16 bytes (got %d)", name, len(raw))
	}
	return nil
}

func (c *Config) validateProduction() []string {
	var errors []string

	if c.Server.HTTP.Enabled {
		if strings.TrimSpace(c.Server.HTTP.AuthSecret) == "" {
			errors = append(errors, "production: http.auth_secret must be set to a stable 32-byte random secret")
		}
		if len(c.Server.HTTP.Users) == 0 {
			errors = append(errors, "production: at least one http.users entry is required; do not rely on the auto-created admin")
		} else if !hasHTTPAdminUser(c.Server.HTTP.Users) {
			errors = append(errors, "production: at least one http.users entry must have role admin")
		}
		if isPublicListenAddress(c.Server.HTTP.Bind) && (c.Server.HTTP.TLSCertFile == "" || c.Server.HTTP.TLSKeyFile == "") {
			errors = append(errors, "production: public http.bind requires tls_cert_file and tls_key_file")
		}
		if isPublicListenAddress(c.Server.HTTP.Bind) && hasWildcardOrigin(c.Server.HTTP.AllowedOrigins) {
			errors = append(errors, "production: public http.bind cannot use wildcard http.allowed_origins")
		}
		if tokenPath := strings.TrimSpace(c.Server.HTTP.TokenPersistencePath); tokenPath != "" && !filepath.IsAbs(tokenPath) {
			errors = append(errors, "production: http.token_persistence_path must be an absolute path")
		}
	}

	if c.Resolution.Recursive && len(c.ACL) == 0 && c.Server.ACLAllowUnrestrictedRecursion {
		errors = append(errors, "production: recursive resolver cannot run open; configure acl rules or disable acl_allow_unrestricted_recursion")
	}

	if c.DNSSEC.Enabled && c.DNSSEC.IgnoreTime {
		errors = append(errors, "production: dnssec.ignore_time must be false")
	}

	storageDataDir := strings.TrimSpace(c.Storage.DataDir)
	if storageDataDir == "" {
		errors = append(errors, "production: storage.data_dir is required so persistent zone DB and IXFR journals do not depend on the daemon working directory")
	} else if !filepath.IsAbs(storageDataDir) {
		errors = append(errors, "production: storage.data_dir must be an absolute path")
	}
	if strings.TrimSpace(c.Storage.EncryptionKey) == "" {
		errors = append(errors, "production: storage.encryption_key is required for persistent zone DB encryption at rest")
	}

	if c.Cluster.Enabled {
		if c.Cluster.AllowInsecureCluster {
			errors = append(errors, "production: cluster.allow_insecure must be false")
		}
		if strings.TrimSpace(c.Cluster.EncryptionKey) == "" {
			errors = append(errors, "production: cluster.encryption_key is required when cluster is enabled")
		}
		if strings.EqualFold(c.Cluster.ConsensusMode, "raft") && strings.TrimSpace(c.Cluster.DataDir) == "" {
			errors = append(errors, "production: cluster.data_dir is required for raft consensus")
		} else if strings.EqualFold(c.Cluster.ConsensusMode, "raft") && !filepath.IsAbs(strings.TrimSpace(c.Cluster.DataDir)) {
			errors = append(errors, "production: cluster.data_dir must be an absolute path")
		}
	}

	if c.Metrics.Enabled && isPublicListenAddress(c.Metrics.Bind) && strings.TrimSpace(c.Metrics.AuthToken) == "" {
		errors = append(errors, "production: public metrics.bind requires metrics.auth_token")
	}

	if len(c.Transfer.AllowList) > 0 && !c.Transfer.RequireTSIG {
		errors = append(errors, "production: transfer.require_tsig must be true when transfer.allow_list is non-empty")
	}
	if c.Transfer.RequireTSIG && len(c.Transfer.AllowList) > 0 && len(c.Transfer.TSIGKeys) == 0 {
		errors = append(errors, "production: transfer.require_tsig needs at least one transfer.tsig_keys entry, otherwise every zone transfer is refused")
	}

	return errors
}

func hasHTTPAdminUser(users []AuthUserConfig) bool {
	for _, user := range users {
		if auth.Role(user.Role) == auth.RoleAdmin {
			return true
		}
	}
	return false
}

func hasWildcardOrigin(origins []string) bool {
	for _, origin := range origins {
		if strings.TrimSpace(origin) == "*" {
			return true
		}
	}
	return false
}

func isPublicListenAddress(addr string) bool {
	if strings.TrimSpace(addr) == "" {
		return true
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	host = strings.Trim(host, "[]")
	if host == "" || host == "0.0.0.0" || host == "::" {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return !strings.EqualFold(host, "localhost")
	}
	return !ip.IsLoopback()
}

func (c *Config) validateViews() []string {
	var errors []string
	names := make(map[string]bool)

	for i, view := range c.Views {
		prefix := fmt.Sprintf("views[%d]", i)

		if view.Name == "" {
			errors = append(errors, fmt.Sprintf("%s: name is required", prefix))
		} else if names[view.Name] {
			errors = append(errors, fmt.Sprintf("%s: duplicate view name '%s'", prefix, view.Name))
		}
		names[view.Name] = true

		if len(view.MatchClients) == 0 {
			errors = append(errors, fmt.Sprintf("%s: at least one match_clients entry is required", prefix))
		}
		for _, cidr := range view.MatchClients {
			if strings.EqualFold(cidr, "any") {
				continue
			}
			if !strings.Contains(cidr, "/") {
				if net.ParseIP(cidr) == nil {
					errors = append(errors, fmt.Sprintf("%s: invalid match_clients entry '%s'", prefix, cidr))
				}
				continue
			}
			if _, _, err := net.ParseCIDR(cidr); err != nil {
				errors = append(errors, fmt.Sprintf("%s: invalid CIDR '%s'", prefix, cidr))
			}
		}
	}

	return errors
}

func (c *Config) validateZoneFiles() []string {
	var errors []string

	for i, zoneFile := range c.Zones {
		path := strings.TrimSpace(zoneFile)
		if path == "" {
			errors = append(errors, fmt.Sprintf("zones[%d]: zone file path cannot be empty", i))
			continue
		}
		info, err := os.Stat(path)
		if err != nil {
			errors = append(errors, fmt.Sprintf("zones[%d]: cannot access zone file %q: %v", i, path, err))
			continue
		}
		if info.IsDir() {
			errors = append(errors, fmt.Sprintf("zones[%d]: %q must be a file, not a directory", i, path))
		}
	}

	if zoneDir := strings.TrimSpace(c.ZoneDir); zoneDir != "" {
		info, err := os.Stat(zoneDir)
		if err != nil {
			errors = append(errors, fmt.Sprintf("zone_dir: cannot access %q: %v", zoneDir, err))
		} else if !info.IsDir() {
			errors = append(errors, fmt.Sprintf("zone_dir: %q must be a directory", zoneDir))
		}
	}

	for i, view := range c.Views {
		for j, zoneFile := range view.ZoneFiles {
			path := strings.TrimSpace(zoneFile)
			if path == "" {
				errors = append(errors, fmt.Sprintf("views[%d].zone_files[%d]: zone file path cannot be empty", i, j))
				continue
			}
			info, err := os.Stat(path)
			if err != nil {
				errors = append(errors, fmt.Sprintf("views[%d].zone_files[%d]: cannot access zone file %q: %v", i, j, path, err))
				continue
			}
			if info.IsDir() {
				errors = append(errors, fmt.Sprintf("views[%d].zone_files[%d]: %q must be a file, not a directory", i, j, path))
			}
		}
	}

	return errors
}

// isValidServerAddress checks if a String is a valid DNS server address (host:port or IP:port).
func isValidServerAddress(addr string) bool {
	if addr == "" {
		return false
	}

	// Handle special cases
	if addr == "localhost" || addr == "127.0.0.1" || addr == "::1" {
		return true
	}

	// Check for port
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		// No port specified - check if it's a valid IP or hostname
		return isValidIP(addr) || isValidHostname(addr)
	}

	// Validate port
	if port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return false
		}
	}

	// Validate host
	return host == "" || isValidIP(host) || isValidHostname(host)
}

// isValidIP checks if a string is a valid IP address.
func isValidIP(s string) bool {
	return net.ParseIP(s) != nil
}

// isValidHostname checks if a string looks like a valid hostname.
func isValidHostname(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}

	// Each label must be valid
	labels := strings.Split(s, ".")
	for _, label := range labels {
		if !isValidLabel(label) {
			return false
		}
	}

	return true
}

// isValidLabel checks if a DNS label is valid.
func isValidLabel(label string) bool {
	if label == "" || len(label) > 63 {
		return false
	}

	// Must start and end with alphanumeric
	if !isAlphaNum(label[0]) || !isAlphaNum(label[len(label)-1]) {
		return false
	}

	// Middle can be alphanumeric or hyphen
	for i := 1; i < len(label)-1; i++ {
		c := label[i]
		if !isAlphaNum(c) && c != '-' {
			return false
		}
	}

	return true
}

// isValidCIDR checks if a string is a valid CIDR notation.
func isValidCIDR(s string) bool {
	_, _, err := net.ParseCIDR(s)
	return err == nil
}

// isValidQueryType reports whether s is a query type the runtime ACL compiler
// (filter.compileACLRules) accepts. It must use the same table,
// protocol.StringToType, or Validate rejects runtime-valid types such as AXFR
// and HTTPS and accepts ones the compiler then refuses (F188).
func isValidQueryType(s string) bool {
	_, ok := protocol.StringToType[strings.ToUpper(strings.TrimSpace(s))]
	return ok
}

// hasAdvertisableDNSAddr reports whether this node advertises a DNS address
// to the cluster: cluster.dns_advertise_addr, else a concrete (non-wildcard,
// non-zero-port) server.tcp_bind/bind entry, where a wildcard entry hides
// concrete entries on the same port (they share its listener). It mirrors
// clusterDNSAdvertiseAddr in cmd/nothingdns (F569).
func (c *Config) hasAdvertisableDNSAddr() bool {
	if c.Cluster.DNSAdvertiseAddr != "" {
		return true
	}
	entries := c.Server.TCPBind
	if len(entries) == 0 {
		entries = c.Server.Bind
	}
	type hp struct{ host, port string }
	addrs := make([]hp, 0, len(entries))
	wildcardPorts := make(map[string]bool)
	for _, e := range entries {
		host, port, err := net.SplitHostPort(e)
		if err != nil {
			host, port = strings.TrimSuffix(strings.TrimPrefix(e, "["), "]"), strconv.Itoa(c.Server.Port)
		}
		ip := net.ParseIP(host)
		wild := host == "" || (ip != nil && ip.IsUnspecified())
		if wild {
			wildcardPorts[port] = true
		}
		addrs = append(addrs, hp{host: host, port: port})
	}
	for _, a := range addrs {
		ip := net.ParseIP(a.host)
		wild := a.host == "" || (ip != nil && ip.IsUnspecified())
		if !wild && !wildcardPorts[a.port] && a.port != "0" {
			return true
		}
	}
	return false
}

// ValidateDNSAdvertiseAddr checks a cluster.dns_advertise_addr value: a
// host:port with a non-empty, non-wildcard host (other nodes dial it) and a
// port in 1-65535.
func ValidateDNSAdvertiseAddr(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("expected host:port")
	}
	if host == "" {
		return fmt.Errorf("empty host")
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		return fmt.Errorf("wildcard host %s is not reachable; use a concrete address", host)
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("port must be 1-65535")
	}
	return nil
}
