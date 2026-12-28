package config

import (
	"fmt"
	"net"
	"os"
	"reflect"
	"strconv"
	"strings"

	"github.com/nothingdns/nothingdns/internal/util"
)

// Config represents the DNS server configuration.
type Config struct {
	// Server configuration
	Server ServerConfig `yaml:"server"`

	// Cluster configuration
	Cluster ClusterConfig `yaml:"cluster"`

	// DNS resolution configuration
	Resolution ResolutionConfig `yaml:"resolution"`

	// Upstream DNS servers
	Upstream UpstreamConfig `yaml:"upstream"`

	// Cache configuration
	Cache CacheConfig `yaml:"cache"`

	// Logging configuration
	Logging LoggingConfig `yaml:"logging"`

	// Metrics configuration
	Metrics MetricsConfig `yaml:"metrics"`

	// Tracing (OpenTelemetry) configuration
	Tracing TracingConfig `yaml:"tracing"`

	// DNSSEC configuration
	DNSSEC DNSSECConfig `yaml:"dnssec"`

	// Storage layer configuration (KV store at-rest encryption etc.)
	Storage StorageConfig `yaml:"storage"`

	// Zone files to load
	Zones []string `yaml:"zones"`

	// Directory for zone file storage (defaults to ./zones/)
	ZoneDir string `yaml:"zone_dir"`

	// ZONEMD enables RFC 8976 zone message digests for integrity verification.
	// When enabled, a ZONEMD record is computed for each zone and included in AXFR.
	ZONEMD bool `yaml:"zonemd"`

	// ACL configuration
	ACL []ACLRule `yaml:"acl"`

	// AllowRecursion lists the networks (CIDRs or IPs) allowed to use
	// recursion: upstream forwarding, iterative resolution and cached
	// answers. Everyone passing the ACL still gets answers from the server's
	// own zones. See AllowRecursionSet for the behaviour when omitted.
	AllowRecursion []string `yaml:"allow_recursion"`

	// AllowRecursionSet records whether allow_recursion appeared in the
	// config (an explicit empty list means "no client may recurse").
	AllowRecursionSet bool `yaml:"-"`

	// RRL configuration
	RRL RRLConfig `yaml:"rrl"`

	// Blocklist configuration
	Blocklist BlocklistConfig `yaml:"blocklist"`

	// RPZ (Response Policy Zone) configuration
	RPZ RPZConfig `yaml:"rpz"`

	// GeoDNS configuration
	GeoDNS GeoDNSConfig `yaml:"geodns"`

	// DNS64 configuration
	DNS64 DNS64Config `yaml:"dns64"`

	// Cookie configuration (RFC 7873)
	Cookie CookieConfig `yaml:"cookie"`

	// Slave zone configuration for automatic zone transfers
	SlaveZones []SlaveZoneConfig `yaml:"slave_zones"`

	// Transfer configuration for serving AXFR/IXFR to secondary servers
	Transfer TransferConfig `yaml:"transfer"`

	// Split-Horizon view configuration
	Views []ViewConfig `yaml:"views"`

	// Memory limit in MB (0 = unlimited). When exceeded, caches are cleared.
	MemoryLimitMB int `yaml:"memory_limit_mb"`

	// Shutdown timeout duration (default: 30s). Maximum time to wait for in-flight
	// queries to complete before force-terminating the server.
	ShutdownTimeout string `yaml:"shutdown_timeout"`

	// IDNA configuration (RFC 5891 - Internationalized Domain Names)
	IDNA IDNAConfig `yaml:"idna"`

	// ODoH configuration (RFC 9230 - Oblivious DNS over HTTPS)
	ODoH ODoHConfig `yaml:"odoh"`

	// mDNS configuration (RFC 6762 - Multicast DNS)
	MDNS mDNSConfig `yaml:"mdns"`

	// Catalog Zone configuration (RFC 9432)
	Catalog CatalogConfig `yaml:"catalog"`

	// DSO configuration (RFC 1034 - DNS Stateful Operations)
	DSO DSOConfig `yaml:"dso"`

	// YANG configuration (RFC 9094 - YANG Models for DNS)
	YANG YANGConfig `yaml:"yang"`
}

// UnmarshalYAML parses YAML into a Config struct.
func UnmarshalYAML(data string) (*Config, error) {
	return UnmarshalYAMLWithEnv(data, true)
}

// UnmarshalYAMLWithEnv parses YAML with optional environment variable expansion.
func UnmarshalYAMLWithEnv(data string, expandEnv bool) (*Config, error) {
	// A UTF-8 byte order mark (written by Windows PowerShell 5.1's
	// Out-File -Encoding UTF8 and some editors) would otherwise glue onto the
	// first key, turning "server:" into an unknown key and silently dropping
	// that whole section.
	data = strings.TrimPrefix(data, "\ufeff")
	parser := NewParser(data)
	node, err := parser.ParseMapping()
	if err != nil {
		return nil, fmt.Errorf("parse error: %w", err)
	}
	if expandEnv {
		expandNodeEnvVars(node)
	}

	cfg := DefaultConfig()
	if err := unmarshalToConfig(node, cfg); err != nil {
		return nil, fmt.Errorf("unmarshal error: %w", err)
	}

	return cfg, nil
}

func expandNodeEnvVars(node *Node) {
	if node == nil {
		return
	}
	if node.Type == NodeScalar {
		node.Value = expandEnvVars(node.Value)
		return
	}
	for _, child := range node.Children {
		expandNodeEnvVars(child)
	}
}

// expandEnvVars expands ${VAR} and $VAR in the input.
// Logs a warning if an environment variable is not set.
func expandEnvVars(input string) string {
	var result strings.Builder
	i := 0

	for i < len(input) {
		if input[i] == '$' {
			// Check for ${VAR} syntax
			if i+1 < len(input) && input[i+1] == '{' {
				// Find closing brace
				end := strings.Index(input[i+2:], "}")
				if end != -1 {
					varName := input[i+2 : i+2+end]
					varValue, ok := os.LookupEnv(varName)
					if !ok {
						// Environment variable not set — warn to prevent silent misconfiguration
						util.Warnf("config: environment variable ${%s} is not set, substituting empty string", varName)
					}
					result.WriteString(varValue)
					i += end + 3
					continue
				}
			}

			// Simple $VAR syntax
			j := i + 1
			for j < len(input) && (isAlphaNum(input[j]) || input[j] == '_') {
				j++
			}
			if j > i+1 {
				varName := input[i+1 : j]
				varValue, ok := os.LookupEnv(varName)
				if !ok {
					// Environment variable not set — warn to prevent silent misconfiguration
					util.Warnf("config: environment variable $%s is not set, substituting empty string", varName)
				}
				result.WriteString(varValue)
				i = j
				continue
			}
		}

		result.WriteByte(input[i])
		i++
	}

	return result.String()
}

func isAlphaNum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

// knownTopLevelConfigKeys is the set of YAML keys the config loader
// recognises at the document root. Anything outside this set is a
// typo — we warn so operators don't silently lose configuration
// (e.g. mis-spelling "blocklist" as "blocklists" used to start the
// server with blocklist disabled and zero indication of the typo).
//
// The list is limited to sections referenced by node.Get(...) in
// unmarshalToConfig. Anything else should warn instead of being
// silently accepted as configured.
var knownTopLevelConfigKeys = map[string]struct{}{
	// Core sections wired through unmarshalToConfig.
	"server": {}, "resolution": {}, "upstream": {}, "cache": {},
	"logging": {}, "metrics": {}, "dnssec": {}, "zones": {},
	"zone_dir": {}, "zonemd": {}, "memory_limit_mb": {},
	"shutdown_timeout": {}, "acl": {}, "allow_recursion": {}, "rrl": {},
	"blocklist": {}, "rpz": {}, "geodns": {}, "dns64": {},
	"cookie": {}, "cluster": {}, "storage": {}, "slave_zones": {},
	"transfer": {}, "views": {}, "dso": {}, "idna": {}, "mdns": {}, "odoh": {},
	"catalog": {}, "yang": {}, "tracing": {},
}

// documentedButUnwiredKeys lists stale documented keys that operators
// may still have in existing config files but that have NO
// corresponding code path inside unmarshalToConfig.
// The settings inside them are silently dropped. Treating them like
// any other unknown key would (rightly) flag them, but the warning
// here is more actionable: it tells the operator the section was
// recognized as a documented stub, not just a typo.
//
// Move keys out of here only when the corresponding section is
// actually wired through unmarshalToConfig.
var documentedButUnwiredKeys = map[string]struct{}{
	"api": {}, "auth": {}, "ddns": {},
	"resolver": {},
}

// unmarshalToConfig unmarshals a node tree into a Config struct.
func unmarshalToConfig(node *Node, cfg *Config) error {
	if node.Type != NodeMapping {
		return fmt.Errorf("expected mapping at root")
	}

	// Warn (don't error) on top-level keys we don't know — wrong
	// section names are a common foot-gun and silently ignoring them
	// means an operator can deploy a "validated" config that does the
	// wrong thing. Stop short of erroring because future versions may
	// add new sections that an older binary doesn't recognise.
	for _, k := range node.Keys() {
		if _, ok := knownTopLevelConfigKeys[k]; ok {
			continue
		}
		if _, ok := documentedButUnwiredKeys[k]; ok {
			// Stale documented examples used these names, but the
			// parser has no branch that reads them. Loud-by-default so
			// the operator can't quietly deploy config whose half is
			// dead weight.
			util.Warnf("config: section %q is a stale documented section "+
				"but is not wired into the daemon — its settings will be ignored", k)
			continue
		}
		util.Warnf("config: unknown top-level key %q — ignored (typo?)", k)
	}

	// Same reasoning, one level down and deeper: a key the loader has no
	// field for is dropped silently, and a dropped `server.bind` typo turns a
	// loopback-only deployment into an open resolver.
	warnUnknownNestedKeys(node, reflect.TypeOf(Config{}))
	// F192: getBool falls back to the default for a value it does not
	// recognise, so `require_tsig: ture` silently left TSIG off while the same
	// typo in an integer key is a load error. Reject it here, once, for every
	// boolean field.
	if err := checkBoolValues(node, reflect.TypeOf(Config{}), ""); err != nil {
		return err
	}
	defer cfg.warnACLAllowOnlyANY() // after the ACL section below is populated
	defer cfg.ignoreUnusableSettings()

	// Server config
	if serverNode := node.Get("server"); serverNode != nil {
		if err := unmarshalServer(serverNode, &cfg.Server); err != nil {
			return fmt.Errorf("server: %w", err)
		}
	}

	// Resolution config
	if resNode := node.Get("resolution"); resNode != nil {
		if err := unmarshalResolution(resNode, &cfg.Resolution); err != nil {
			return fmt.Errorf("resolution: %w", err)
		}
	}

	// Upstream config
	if upstreamNode := node.Get("upstream"); upstreamNode != nil {
		if err := unmarshalUpstream(upstreamNode, &cfg.Upstream); err != nil {
			return fmt.Errorf("upstream: %w", err)
		}
	}

	// Cache config
	if cacheNode := node.Get("cache"); cacheNode != nil {
		if err := unmarshalCache(cacheNode, &cfg.Cache); err != nil {
			return fmt.Errorf("cache: %w", err)
		}
	}

	// Logging config
	if loggingNode := node.Get("logging"); loggingNode != nil {
		if err := unmarshalLogging(loggingNode, &cfg.Logging); err != nil {
			return fmt.Errorf("logging: %w", err)
		}
	}

	// Metrics config
	if metricsNode := node.Get("metrics"); metricsNode != nil {
		if err := unmarshalMetrics(metricsNode, &cfg.Metrics); err != nil {
			return fmt.Errorf("metrics: %w", err)
		}
	}

	// Tracing config
	if tracingNode := node.Get("tracing"); tracingNode != nil {
		if err := unmarshalTracing(tracingNode, &cfg.Tracing); err != nil {
			return fmt.Errorf("tracing: %w", err)
		}
	}

	// DNSSEC config
	if dnssecNode := node.Get("dnssec"); dnssecNode != nil {
		if err := unmarshalDNSSEC(dnssecNode, &cfg.DNSSEC); err != nil {
			return fmt.Errorf("dnssec: %w", err)
		}
	}

	// Zones list. A single scalar is one zone file, as for every other string
	// list (F193: it used to be dropped silently).
	if zonesNode := node.Get("zones"); zonesNode != nil {
		switch {
		case zonesNode.Type == NodeSequence:
			cfg.Zones = zonesNode.getStringSlice()
		case zonesNode.Type == NodeScalar && zonesNode.Value != "":
			cfg.Zones = []string{zonesNode.Value}
		case zonesNode.Type == NodeMapping && len(zonesNode.Children) > 0:
			return fmt.Errorf("zones: expected a list of zone files, got a mapping")
		}
	}

	// Zone directory
	if zdn := node.Get("zone_dir"); zdn != nil && zdn.Value != "" {
		cfg.ZoneDir = zdn.Value
	}

	cfg.ZONEMD = getBool(node, "zonemd", cfg.ZONEMD)
	cfg.ShutdownTimeout = getString(node, "shutdown_timeout", cfg.ShutdownTimeout)

	// Memory limit
	if mlNode := node.Get("memory_limit_mb"); mlNode != nil && mlNode.Value != "" {
		v, err := strconv.Atoi(mlNode.Value)
		if err != nil {
			return fmt.Errorf("memory_limit_mb: invalid integer %q: %w", mlNode.Value, err)
		}
		if v < 0 {
			return fmt.Errorf("memory_limit_mb: must be non-negative, got %d", v)
		}
		cfg.MemoryLimitMB = v
	}

	// ACL rules
	aclItems, err := listItems(node, "acl", reflect.TypeOf(ACLRule{}))
	if err != nil {
		return err
	}
	for _, ruleNode := range aclItems {
		var rule ACLRule
		rule.Name = ruleNode.GetString("name")
		rule.Action = ruleNode.GetString("action")
		rule.Redirect = ruleNode.GetString("redirect")
		rule.Networks = aclMatchList(ruleNode, len(cfg.ACL), "networks", "CLIENT", func(v string) bool {
			return net.ParseIP(v) != nil || isValidCIDR(v)
		})
		rule.Types = aclMatchList(ruleNode, len(cfg.ACL), "types", "QUERY TYPE", isValidQueryType)
		cfg.ACL = append(cfg.ACL, rule)
	}

	// Recursion allow list
	if recNode := node.Get("allow_recursion"); recNode != nil {
		cfg.AllowRecursionSet = true
		cfg.AllowRecursion = getStringSlice(node, "allow_recursion", nil)
	}

	// RRL config
	if rrlNode := node.Get("rrl"); rrlNode != nil {
		if err := unmarshalRRL(rrlNode, &cfg.RRL); err != nil {
			return fmt.Errorf("rrl: %w", err)
		}
	}

	// Blocklist config
	if blocklistNode := node.Get("blocklist"); blocklistNode != nil {
		if err := unmarshalBlocklist(blocklistNode, &cfg.Blocklist); err != nil {
			return fmt.Errorf("blocklist: %w", err)
		}
	}

	// RPZ config
	if rpzNode := node.Get("rpz"); rpzNode != nil {
		if err := unmarshalRPZ(rpzNode, &cfg.RPZ); err != nil {
			return fmt.Errorf("rpz: %w", err)
		}
	}

	// GeoDNS config
	if geodnsNode := node.Get("geodns"); geodnsNode != nil {
		if err := unmarshalGeoDNS(geodnsNode, &cfg.GeoDNS); err != nil {
			return fmt.Errorf("geodns: %w", err)
		}
	}

	// DNS64 config
	if dns64Node := node.Get("dns64"); dns64Node != nil {
		if err := unmarshalDNS64(dns64Node, &cfg.DNS64); err != nil {
			return fmt.Errorf("dns64: %w", err)
		}
	}

	// Cookie config (RFC 7873)
	if cookieNode := node.Get("cookie"); cookieNode != nil {
		if err := unmarshalCookie(cookieNode, &cfg.Cookie); err != nil {
			return fmt.Errorf("cookie: %w", err)
		}
	}

	// Cluster config
	if clusterNode := node.Get("cluster"); clusterNode != nil {
		if err := unmarshalCluster(clusterNode, &cfg.Cluster); err != nil {
			return fmt.Errorf("cluster: %w", err)
		}
	}

	// Storage config (L-6)
	if storageNode := node.Get("storage"); storageNode != nil {
		cfg.Storage.DataDir = storageNode.GetString("data_dir")
		cfg.Storage.EncryptionKey = storageNode.GetString("encryption_key")
	}

	// Slave zones config
	slaveItems, err := listItems(node, "slave_zones", reflect.TypeOf(SlaveZoneConfig{}))
	if err != nil {
		return err
	}
	for _, slaveNode := range slaveItems {
		var slave SlaveZoneConfig
		slave.ZoneName = slaveNode.GetString("zone_name")
		slave.TransferType = slaveNode.GetString("transfer_type")
		if slave.TransferType == "" {
			slave.TransferType = "ixfr"
		}
		slave.TSIGKeyName = slaveNode.GetString("tsig_key_name")
		slave.TSIGSecret = slaveNode.GetString("tsig_secret")
		slave.Timeout = slaveNode.GetString("timeout")
		if slave.Timeout == "" {
			slave.Timeout = "30s"
		}
		slave.RetryInterval = slaveNode.GetString("retry_interval")
		if slave.RetryInterval == "" {
			slave.RetryInterval = "5m"
		}
		if slave.MaxRetries, err = getRequiredInt(slaveNode, "max_retries", 0); err != nil {
			return fmt.Errorf("slave_zones: %w", err)
		}

		// Parse masters
		if mastersNode := slaveNode.Get("masters"); mastersNode != nil {
			if mastersNode.Type == NodeSequence {
				slave.Masters = mastersNode.getStringSlice()
			} else if mastersNode.Type == NodeScalar {
				slave.Masters = []string{mastersNode.Value}
			}
		}

		cfg.SlaveZones = append(cfg.SlaveZones, slave)
	}

	// Transfer serving config
	if transferNode := node.Get("transfer"); transferNode != nil {
		cfg.Transfer.AllowList = getOptionalList(transferNode, "allow_list", cfg.Transfer.AllowList)
		cfg.Transfer.RequireTSIG = getBool(transferNode, "require_tsig", cfg.Transfer.RequireTSIG)
		cfg.Transfer.JournalDir = transferNode.GetString("journal_dir")
		cfg.Transfer.AlsoNotify = getOptionalList(transferNode, "also_notify", cfg.Transfer.AlsoNotify)
		cfg.Transfer.NotifyKey = transferNode.GetString("notify_key")
		keyItems, err := listItems(transferNode, "tsig_keys", reflect.TypeOf(TransferTSIGKeyConfig{}))
		if err != nil {
			return fmt.Errorf("transfer: %w", err)
		}
		for _, keyNode := range keyItems {
			key := TransferTSIGKeyConfig{
				Name:         keyNode.GetString("name"),
				Algorithm:    keyNode.GetString("algorithm"),
				Secret:       keyNode.GetString("secret"),
				AllowedCIDRs: getStringSlice(keyNode, "allowed_cidrs", nil),
				AllowUpdate:  getStringSlice(keyNode, "allow_update", nil),
			}
			if key.Algorithm == "" {
				key.Algorithm = "hmac-sha256"
			}
			cfg.Transfer.TSIGKeys = append(cfg.Transfer.TSIGKeys, key)
		}
	}

	// IDNA config
	if idnaNode := node.Get("idna"); idnaNode != nil {
		cfg.IDNA.Enabled = getBool(idnaNode, "enabled", cfg.IDNA.Enabled)
		cfg.IDNA.UseSTD3Rules = getBool(idnaNode, "use_std3_rules", cfg.IDNA.UseSTD3Rules)
		cfg.IDNA.AllowUnassigned = getBool(idnaNode, "allow_unassigned", cfg.IDNA.AllowUnassigned)
		cfg.IDNA.CheckBidi = getBool(idnaNode, "check_bidi", cfg.IDNA.CheckBidi)
		cfg.IDNA.CheckJoiner = getBool(idnaNode, "check_joiner", cfg.IDNA.CheckJoiner)
	}

	// mDNS config
	if mdnsNode := node.Get("mdns"); mdnsNode != nil {
		cfg.MDNS.Enabled = getBool(mdnsNode, "enabled", cfg.MDNS.Enabled)
		cfg.MDNS.MulticastIP = getString(mdnsNode, "multicast_ip", cfg.MDNS.MulticastIP)
		if portNode := mdnsNode.Get("port"); portNode != nil && portNode.Value != "" {
			var err error
			if cfg.MDNS.Port, err = getRequiredInt(mdnsNode, "port", cfg.MDNS.Port); err != nil {
				return fmt.Errorf("mdns: %w", err)
			}
		}
		cfg.MDNS.Browser = getBool(mdnsNode, "browser", cfg.MDNS.Browser)
		cfg.MDNS.HostName = getString(mdnsNode, "hostname", cfg.MDNS.HostName)
	}

	// ODoH config
	if odohNode := node.Get("odoh"); odohNode != nil {
		cfg.ODoH.Enabled = getBool(odohNode, "enabled", cfg.ODoH.Enabled)
		cfg.ODoH.Bind = getString(odohNode, "bind", cfg.ODoH.Bind)
		cfg.ODoH.TargetURL = getString(odohNode, "target_url", cfg.ODoH.TargetURL)
		cfg.ODoH.ProxyURL = getString(odohNode, "proxy_url", cfg.ODoH.ProxyURL)
		var err error
		if cfg.ODoH.KEM, err = getRequiredInt(odohNode, "kem", cfg.ODoH.KEM); err != nil {
			return fmt.Errorf("odoh: %w", err)
		}
		if cfg.ODoH.KDF, err = getRequiredInt(odohNode, "kdf", cfg.ODoH.KDF); err != nil {
			return fmt.Errorf("odoh: %w", err)
		}
		if cfg.ODoH.AEAD, err = getRequiredInt(odohNode, "aead", cfg.ODoH.AEAD); err != nil {
			return fmt.Errorf("odoh: %w", err)
		}
	}

	// Catalog Zone config
	if catalogNode := node.Get("catalog"); catalogNode != nil {
		cfg.Catalog.Enabled = getBool(catalogNode, "enabled", cfg.Catalog.Enabled)
		cfg.Catalog.CatalogZone = getString(catalogNode, "catalog_zone", cfg.Catalog.CatalogZone)
		cfg.Catalog.ProducerClass = getString(catalogNode, "producer_class", cfg.Catalog.ProducerClass)
		cfg.Catalog.ConsumerClass = getString(catalogNode, "consumer_class", cfg.Catalog.ConsumerClass)
	}

	// DSO config
	if dsoNode := node.Get("dso"); dsoNode != nil {
		cfg.DSO.Enabled = getBool(dsoNode, "enabled", cfg.DSO.Enabled)
		cfg.DSO.SessionTimeout = getString(dsoNode, "session_timeout", cfg.DSO.SessionTimeout)
		if maxSessionsNode := dsoNode.Get("max_sessions"); maxSessionsNode != nil && maxSessionsNode.Value != "" {
			var err error
			if cfg.DSO.MaxSessions, err = getRequiredInt(dsoNode, "max_sessions", cfg.DSO.MaxSessions); err != nil {
				return fmt.Errorf("dso: %w", err)
			}
		}
		cfg.DSO.HeartbeatInterval = getString(dsoNode, "heartbeat_interval", cfg.DSO.HeartbeatInterval)
	}

	// YANG config
	if yangNode := node.Get("yang"); yangNode != nil {
		cfg.YANG.Enabled = getBool(yangNode, "enabled", cfg.YANG.Enabled)
		cfg.YANG.EnableCLI = getBool(yangNode, "enable_cli", cfg.YANG.EnableCLI)
		cfg.YANG.EnableNETCONF = getBool(yangNode, "enable_netconf", cfg.YANG.EnableNETCONF)
		cfg.YANG.NETCONFBind = getString(yangNode, "netconf_bind", cfg.YANG.NETCONFBind)
		cfg.YANG.Models = getStringSlice(yangNode, "models", cfg.YANG.Models)
	}

	// Parse views (split-horizon)
	viewItems, err := listItems(node, "views", reflect.TypeOf(ViewConfig{}))
	if err != nil {
		return err
	}
	for _, viewNode := range viewItems {
		var view ViewConfig
		view.Name = viewNode.GetString("name")
		view.MatchClients = getStringSlice(viewNode, "match_clients", nil)
		view.ZoneFiles = getStringSlice(viewNode, "zone_files", nil)
		cfg.Views = append(cfg.Views, view)
	}

	return nil
}

// Helper functions for unmarshaling

// listItems returns the mapping items of a list-of-mappings key (acl, views,
// slave_zones, http.users, dnssec.signing.keys) whose items are of type elem.
// An absent or empty value yields no items. A scalar, a non-mapping item, or a
// mapping that carries the item's own keys is an error (F193): a rule written
// without its "- " marker parses as a mapping, and dropping it silently removed
// e.g. an ACL deny rule while the config still validated. A mapping with only
// foreign keys (e.g. `acl: {rules: []}`) is already reported as unknown keys
// by warnUnknownNestedKeys and still yields no items.
func listItems(node *Node, key string, elem reflect.Type) ([]*Node, error) {
	child := node.Get(key)
	if child == nil || isEmptyNode(child) {
		return nil, nil
	}
	if child.Type == NodeMapping {
		fields := yamlFields(elem)
		for _, k := range child.Keys() {
			if _, ok := fields[k]; ok {
				return nil, fmt.Errorf("%s: expected a list of \"- key: value\" items, got a mapping (missing \"- \" before %q?)", key, k)
			}
		}
		return nil, nil
	}
	if child.Type != NodeSequence {
		return nil, fmt.Errorf("%s: expected a list of \"- key: value\" items, got a %s", key, strings.ToLower(child.Type.String()))
	}
	items := make([]*Node, 0, len(child.Children))
	for i, item := range child.Children {
		if item == nil || isEmptyNode(item) {
			continue
		}
		if item.Type != NodeMapping {
			return nil, fmt.Errorf("%s[%d]: expected a mapping, got %s %q", key, i, strings.ToLower(item.Type.String()), item.Value)
		}
		items = append(items, item)
	}
	return items, nil
}

// isEmptyNode reports an empty value: `key:` with nothing after it, or {}.
func isEmptyNode(n *Node) bool {
	return (n.Type == NodeScalar && n.Value == "") || (n.Type == NodeMapping && len(n.Children) == 0)
}

// checkBoolValues rejects a boolean field whose value getBool would not
// recognise. An empty value (e.g. an unset ${VAR}) still means the default.
func checkBoolValues(node *Node, t reflect.Type, path string) error {
	t = derefType(t)
	if node == nil || node.Type != NodeMapping || t.Kind() != reflect.Struct {
		return nil
	}
	fields := yamlFields(t)
	for _, key := range node.Keys() {
		ft, ok := fields[key]
		if !ok {
			continue
		}
		child := node.Get(key)
		if child == nil {
			continue
		}
		p := key
		if path != "" {
			p = path + "." + key
		}
		if ft.Kind() == reflect.Bool {
			if child.Type != NodeScalar {
				return fmt.Errorf("%s: expected a boolean (true/false), got a %s", p, strings.ToLower(child.Type.String()))
			}
			switch strings.ToLower(child.Value) {
			case "", "true", "yes", "on", "1", "false", "no", "off", "0":
			default:
				return fmt.Errorf("%s: invalid boolean %q (use true or false)", p, child.Value)
			}
			continue
		}
		switch child.Type {
		case NodeMapping:
			if err := checkBoolValues(child, ft, p); err != nil {
				return err
			}
		case NodeSequence:
			for _, item := range child.Children {
				if err := checkBoolValues(item, ft, p); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// aclMatchList reads networks or types of an ACL rule; valid tells whether a
// single value can be used. "networks: 10.0.0.0/8" is a list of one; it used to
// be dropped, and the allow rule then admitted everyone (F976). A value that
// cannot be used is still dropped, and the rule then matches everything, but
// with a warning: it must not keep a server down that ran before (F1019).
func aclMatchList(rule *Node, index int, key, all string, valid func(string) bool) []string {
	child := rule.Get(key)
	if child == nil {
		return nil
	}
	problem := "is empty"
	switch child.Type {
	case NodeSequence:
		if list := child.getStringSlice(); len(list) > 0 {
			return list // a bad entry in a list is an error in Validate
		}
	case NodeScalar:
		value := strings.TrimSpace(child.Value)
		if valid(value) {
			return []string{value}
		}
		if value != "" {
			problem = fmt.Sprintf("%q is not usable (write a list)", value)
		}
	default:
		problem = "is not a list"
	}
	util.Warnf("config: acl[%d] (%q): %s %s: ignored, THE RULE MATCHES EVERY %s. Correct it, or remove the key if that is intended.",
		index, rule.GetString("name"), key, problem, all)
	return nil
}

// ignoreUnusableSettings replaces settings that older releases ignored without
// a word by what they had the effect of, and warns, so that an upgrade does not
// keep the server down (F1019). Called from the load path, once per load.
func (c *Config) ignoreUnusableSettings() {
	if m := c.Cluster.ConsensusMode; c.Cluster.Enabled && m != "raft" && m != "swim" && m != "" {
		util.Warnf("config: cluster.consensus_mode %q is unknown (raft or swim, in lower case): running as swim, WITHOUT Raft replication", m)
		c.Cluster.ConsensusMode = "swim"
	}

	// With dnssec.enabled these have always been errors.
	s := &c.DNSSEC.Signing
	if c.DNSSEC.Enabled || !s.Enabled {
		return
	}
	if len(appendPositiveDurationValidation(nil, "", "", s.SignatureValidity)) > 0 {
		util.Warnf("config: dnssec.signing.signature_validity %q is not a positive duration such as 720h (there is no unit for days): using the default, 720h", s.SignatureValidity)
		s.SignatureValidity = ""
	}
	if s.NSEC3 != nil && s.NSEC3.Iterations > MaxNSEC3Iterations {
		util.Warnf("config: dnssec.signing.nsec3.iterations %d exceeds the maximum of %d: using 0, the recommended value (RFC 9276)", s.NSEC3.Iterations, MaxNSEC3Iterations)
		s.NSEC3.Iterations = 0
	}
	var keys []KeyConfig
	for i, key := range s.Keys {
		if key.PrivateKey == "" {
			util.Warnf("config: dnssec.signing.keys[%d] has no private_key: key ignored", i)
			continue
		}
		if key.Type != "" && key.Type != "ksk" && key.Type != "zsk" {
			util.Warnf("config: dnssec.signing.keys[%d]: type %q is unknown (ksk or zsk): used as zsk", i, key.Type)
			key.Type = "zsk"
		}
		keys = append(keys, key)
	}
	if s.Keys = keys; len(keys) == 0 {
		util.Warnf("config: dnssec.signing is enabled without a usable key: ZONES ARE SERVED UNSIGNED")
		s.Enabled = false
	}
}

func getString(node *Node, key string, defaultValue string) string {
	if child := node.Get(key); child != nil && child.Type == NodeScalar {
		return child.Value
	}
	return defaultValue
}

func getStringSlice(node *Node, key string, defaultValue []string) []string {
	if child := node.Get(key); child != nil {
		if child.Type == NodeSequence {
			return child.getStringSlice()
		}
		if child.Type == NodeScalar {
			// Single value as slice
			return []string{child.Value}
		}
	}
	return defaultValue
}

// getOptionalList is getStringSlice for a list that may be left empty: a key
// with nothing under it, or only comments, has no entries. getStringSlice reads
// it as one empty entry, which is then refused. Do not use it where an absent
// key means "everyone", such as allow_recursion; an empty transfer.allow_list
// allows nobody.
func getOptionalList(node *Node, key string, defaultValue []string) []string {
	if child := node.Get(key); child != nil && child.Type == NodeScalar && strings.TrimSpace(child.Value) == "" {
		return nil
	}
	return getStringSlice(node, key, defaultValue)
}

func getBool(node *Node, key string, defaultValue bool) bool {
	if child := node.Get(key); child != nil && child.Type == NodeScalar {
		switch strings.ToLower(child.Value) {
		case "true", "yes", "on", "1":
			return true
		case "false", "no", "off", "0":
			return false
		}
	}
	return defaultValue
}

// Validate checks the configuration for errors and returns a list of validation problems.
func (c *Config) Validate() []string {
	var errors []string

	// Validate server configuration
	errors = append(errors, c.validateServer()...)

	// Validate that no secret field still contains a known placeholder
	// from a shipped template (VULN-050).
	errors = append(errors, c.validateSecrets()...)

	// Validate HTTP dashboard/API users against the auth store invariants.
	errors = append(errors, c.validateHTTPUsers()...)

	// Validate DNS Cookie configuration
	errors = append(errors, c.validateCookie()...)

	// Validate DSO configuration
	errors = append(errors, c.validateDSO()...)

	// Validate extension configurations
	errors = append(errors, c.validateExtensions()...)

	// Validate upstream configuration
	errors = append(errors, c.validateUpstream()...)

	// Validate recursive resolution configuration
	errors = append(errors, c.validateResolution()...)

	// Validate cache configuration
	errors = append(errors, c.validateCache()...)

	// Validate logging configuration
	errors = append(errors, c.validateLogging()...)

	// Validate metrics configuration
	errors = append(errors, c.validateMetrics()...)
	errors = append(errors, c.validateTracing()...)

	// Validate DNSSEC configuration
	errors = append(errors, c.validateDNSSEC()...)

	// Validate ACL rules
	errors = append(errors, c.validateACL()...)

	// Validate blocklist configuration
	errors = append(errors, c.validateBlocklist()...)

	// Validate RPZ configuration
	errors = append(errors, c.validateRPZ()...)

	// Validate GeoDNS configuration
	errors = append(errors, c.validateGeoDNS()...)

	// Validate DNS64 configuration
	errors = append(errors, c.validateDNS64()...)

	// Validate cluster configuration
	errors = append(errors, c.validateCluster()...)

	// Validate slave zones configuration
	errors = append(errors, c.validateSlaveZones()...)

	// Validate transfer serving configuration
	errors = append(errors, c.validateTransfer()...)

	// Validate views (split-horizon) configuration
	errors = append(errors, c.validateViews()...)

	// Validate configured zone file sources.
	errors = append(errors, c.validateZoneFiles()...)

	return errors
}

// ValidateProduction applies the normal validation plus deployment gates for
// settings that are technically valid for development or staging but unsafe
// for an internet-facing production daemon.
func (c *Config) ValidateProduction() []string {
	errors := c.Validate()
	return append(errors, c.validateProduction()...)
}
