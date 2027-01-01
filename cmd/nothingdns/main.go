// NothingDNS - Main server binary
// Zero-dependency DNS server written in pure Go

package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/nothingdns/nothingdns/internal/api"
	"github.com/nothingdns/nothingdns/internal/audit"
	"github.com/nothingdns/nothingdns/internal/auth"
	"github.com/nothingdns/nothingdns/internal/blocklist"
	"github.com/nothingdns/nothingdns/internal/cache"
	"github.com/nothingdns/nothingdns/internal/config"
	"github.com/nothingdns/nothingdns/internal/dashboard"
	"github.com/nothingdns/nothingdns/internal/dnscookie"
	"github.com/nothingdns/nothingdns/internal/dnssec"
	"github.com/nothingdns/nothingdns/internal/dso"
	"github.com/nothingdns/nothingdns/internal/filter"
	"github.com/nothingdns/nothingdns/internal/geodns"
	"github.com/nothingdns/nothingdns/internal/mdns"
	"github.com/nothingdns/nothingdns/internal/metrics"
	"github.com/nothingdns/nothingdns/internal/odoh"
	"github.com/nothingdns/nothingdns/internal/otel"
	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/resolver"
	"github.com/nothingdns/nothingdns/internal/rpz"
	"github.com/nothingdns/nothingdns/internal/storage"
	"github.com/nothingdns/nothingdns/internal/util"
	"github.com/nothingdns/nothingdns/internal/zone"
)

const (
	Name                        = "NothingDNS"
	systemConfigPath            = "/etc/nothingdns/nothingdns.yaml"
	localConfigPath             = "config.yaml"
	maxConfigFileSize           = 4 << 20
	maxDNSSECPrivateKeyFileSize = 64 << 10
)

var (
	configPath = flag.String("config", systemConfigPath, "Path to configuration file")
)

type blocklistReloader interface {
	Reload() error
	Stats() blocklist.Stats
}

type rpzReloader interface {
	Reload() error
	Stats() rpz.Stats
}

func effectiveHTTPConfig(cfg *config.Config) config.HTTPConfig {
	httpCfg := cfg.Server.HTTP
	if httpCfg.ODoHKEM == 0 {
		httpCfg.ODoHKEM = cfg.ODoH.KEM
	}
	if httpCfg.ODoHKDF == 0 {
		httpCfg.ODoHKDF = cfg.ODoH.KDF
	}
	if httpCfg.ODoHAEAD == 0 {
		httpCfg.ODoHAEAD = cfg.ODoH.AEAD
	}
	if httpCfg.ODoHPath == "" {
		httpCfg.ODoHPath = "/odoh"
	}
	if cfg.ODoH.Enabled {
		httpCfg.Enabled = true
		httpCfg.ODoHEnabled = true
		if httpCfg.Bind == "" && cfg.ODoH.Bind != "" {
			httpCfg.Bind = cfg.ODoH.Bind
		}
	}
	return httpCfg
}

func buildODoHConfig(cfg *config.Config, httpCfg config.HTTPConfig) *odoh.ODoHConfig {
	odohCfg := &odoh.ODoHConfig{
		TargetName: httpCfg.Bind,
		ProxyName:  httpCfg.Bind,
		HPKEKEM:    httpCfg.ODoHKEM,
		HPKEKDF:    httpCfg.ODoHKDF,
		HPKEAEAD:   httpCfg.ODoHAEAD,
	}
	if cfg.ODoH.Enabled {
		odohCfg.HPKEKEM = cfg.ODoH.KEM
		odohCfg.HPKEKDF = cfg.ODoH.KDF
		odohCfg.HPKEAEAD = cfg.ODoH.AEAD
		odohCfg.TargetURL = cfg.ODoH.TargetURL
		odohCfg.ProxyURL = cfg.ODoH.ProxyURL
	}
	return odohCfg
}

func reloadConfiguredZoneFiles(handler *integratedHandler, zoneManager *zone.Manager, zoneFiles map[string]string, configuredZoneFiles []string, loadZoneFileFunc func(string) (*zone.Zone, error), logger *util.Logger) (int, error) {
	loaded, err := prepareConfiguredZoneFiles(configuredZoneFiles, loadZoneFileFunc)
	if err != nil {
		return 0, err
	}
	applyConfiguredZoneFiles(handler, zoneManager, zoneFiles, loaded, logger)
	return len(loaded), nil
}

type loadedZoneFile struct {
	zone *zone.Zone
	file string
	// read is the file as it was when zone was parsed from it, and load
	// parses it again; applyConfiguredZoneFiles uses them to catch a file
	// that changed after it was read (F733).
	read os.FileInfo
	load func(string) (*zone.Zone, error)
}

func prepareConfiguredZoneFiles(configuredZoneFiles []string, loadZoneFileFunc func(string) (*zone.Zone, error)) ([]loadedZoneFile, error) {
	loaded := make([]loadedZoneFile, 0, len(configuredZoneFiles))
	for _, zoneFile := range configuredZoneFiles {
		read, _ := os.Stat(zoneFile)
		z, err := loadZoneFileFunc(zoneFile)
		if err != nil {
			return nil, fmt.Errorf("loading zone file %s: %w", zoneFile, err)
		}
		loaded = append(loaded, loadedZoneFile{zone: z, file: zoneFile, read: read, load: loadZoneFileFunc})
	}
	return loaded, nil
}

func applyConfiguredZoneFiles(handler *integratedHandler, zoneManager *zone.Manager, zoneFiles map[string]string, loaded []loadedZoneFile, logger *util.Logger) {
	// Save: record stale file-backed origins (tracked in zoneFiles) so we can
	// restore them if any step fails. Only file-backed origins are in zoneFiles;
	// KV/API-created zones are not, so deleting only tracked origins preserves them.
	staleOrigins := make([]string, 0, len(zoneFiles))
	for origin := range zoneFiles {
		staleOrigins = append(staleOrigins, origin)
	}

	// Swap: delete stale file-backed zones from the manager AND the handler map.
	// zoneManager.zones accumulates all ever-loaded file-backed zones across
	// reloads; without this, a zone removed from config leaks through
	// RebuildZoneTree via zoneManager.List(). RebuildZoneTree also merges
	// handler.zones as a source (and hands the merged map to
	// NewMultiZoneProvider), so pruning only the manager left the removed zone
	// in handler.zones — the zone kept being served with its stale records even
	// though the operator had deleted it from the config. Prune every tracked
	// origin from both stores, and from the zoneFiles tracking map so it does
	// not accumulate stale origins (and so the next reload's staleOrigins is
	// accurate). KV/API-created zones are never in zoneFiles, so they are
	// preserved.
	// F726: a zone whose last write-back to its file failed holds API
	// changes the file lacks (the database copy has them too). Reloading the
	// older file would drop them from service, and the next mutation would
	// overwrite the database copy, losing them for good: keep the zone and
	// retry the write.
	// F733: a reload reads the files long before it applies them (blocklist
	// downloads and upstream setup run in between). A record change made
	// meanwhile is written back to the file, so the copy read earlier lacks
	// it: installing that copy dropped the change, and the next write-back
	// removed it from the file too. Read a file that changed since again;
	// if it no longer parses, keep the running zone the server wrote.
	for i, item := range loaded {
		if item.read == nil || item.load == nil {
			continue
		}
		if now, err := os.Stat(item.file); err == nil && os.SameFile(item.read, now) &&
			now.ModTime().Equal(item.read.ModTime()) && now.Size() == item.read.Size() {
			continue
		}
		if z, err := item.load(item.file); err == nil {
			loaded[i].zone = z
		} else if cur, ok := zoneManager.Get(item.zone.Origin); ok && zoneManager.ZoneFile(item.zone.Origin) == item.file {
			logger.Warnf("Zone %s: %s changed during the reload and no longer loads (%v); keeping the running zone", cur.Origin, item.file, err)
			loaded[i].zone = cur
		}
	}

	var kept []loadedZoneFile
	for i, item := range loaded {
		if item.zone.SOA == nil {
			continue
		}
		if cur := zoneManager.FileBehind(item.zone.Origin, item.zone.SOA.Serial); cur != nil {
			logger.Warnf("Zone %s: %s is older than the zone (its last write failed); keeping the changes made through the API and writing them to the file",
				cur.Origin, item.file)
			loaded[i].zone = cur
			kept = append(kept, loaded[i])
		}
	}

	zoneManager.RemoveZones(staleOrigins...)
	handler.zonesMu.Lock()
	// A zone whose file did not change keeps its cached answers: the new
	// object takes over the old one's cache tag before it is published.
	for _, item := range loaded {
		item.zone.InheritCacheTag(handler.zones[item.zone.Origin])
	}
	for _, origin := range staleOrigins {
		delete(handler.zones, origin)
		delete(zoneFiles, origin)
	}
	handler.zonesMu.Unlock()

	// Load: add the new zone set.
	for _, item := range loaded {
		zoneManager.LoadZone(item.zone, item.file)
	}
	for _, item := range kept {
		if err := zoneManager.PersistZone(item.zone.Origin); err != nil {
			logger.Warnf("Zone %s: writing it to %s failed again: %v", item.zone.Origin, item.file, err)
		}
	}

	for _, item := range loaded {
		handler.zonesMu.Lock()
		handler.zones[item.zone.Origin] = item.zone
		handler.zonesMu.Unlock()
		zoneFiles[item.zone.Origin] = item.file
		logger.Infof("Reloaded zone %s", item.zone.Origin)
		// Do NOT mirror file-backed zones into the KV store: the zone
		// file is their durable source, and a KV copy would resurrect
		// the zone after the operator removes it from the config.
	}

	handler.RebuildZoneTree()
}

func reloadConfiguredViews(handler *integratedHandler, views []config.ViewConfig, loadZoneFileFunc func(string) (*zone.Zone, error), logger *util.Logger) error {
	plan, count, err := prepareConfiguredViews(handler, views, loadZoneFileFunc)
	if err != nil {
		return err
	}
	applyConfiguredViews(handler, plan, count, logger)
	return nil
}

func prepareConfiguredViews(handler *integratedHandler, views []config.ViewConfig, loadZoneFileFunc func(string) (*zone.Zone, error)) (*viewReloadPlan, int, error) {
	viewConfigs := make([]filter.ViewConfig, len(views))
	for i, v := range views {
		viewConfigs[i] = filter.ViewConfig{
			Name:         v.Name,
			MatchClients: v.MatchClients,
			ZoneFiles:    v.ZoneFiles,
		}
	}
	plan, err := handler.prepareReloadViews(viewConfigs, loadZoneFileFunc)
	if err != nil {
		return nil, len(viewConfigs), fmt.Errorf("reloading configured split-horizon views: %w", err)
	}
	return plan, len(viewConfigs), nil
}

func applyConfiguredViews(handler *integratedHandler, plan *viewReloadPlan, count int, logger *util.Logger) {
	handler.applyReloadViews(plan)
	if count == 0 {
		logger.Info("Cleared split-horizon views")
	} else {
		logger.Infof("Reloaded split-horizon views")
	}
}

type upstreamReloadPlan struct {
	upstreamManager *UpstreamManager
	dnssecManager   *DNSSECManager
	dnssecFetch     *dnssecResolverAdapter
	// iterative is the iterative resolver built from the reloaded config
	// (nil when resolution.recursive is false); it replaces the running one
	// only when replaceIterative is set (F617).
	iterative        *resolver.Resolver
	replaceIterative bool
}

func prepareUpstreamComponents(cfg *config.Config, logger *util.Logger) (*upstreamReloadPlan, error) {
	nextUpstreamManager, err := NewUpstreamManager(cfg, logger)
	if err != nil {
		return nil, err
	}
	nextDNSSECFetch := nextUpstreamManager.Resolver()
	nextDNSSECManager, err := NewDNSSECManager(cfg, nextDNSSECFetch, logger)
	if err != nil {
		nextUpstreamManager.Stop()
		return nil, err
	}
	return &upstreamReloadPlan{
		upstreamManager: nextUpstreamManager,
		dnssecManager:   nextDNSSECManager,
		dnssecFetch:     nextDNSSECFetch,
	}, nil
}

func applyUpstreamComponents(plan *upstreamReloadPlan, current *UpstreamManager, handler *integratedHandler, apiServer *api.Server) {
	if plan == nil || plan.upstreamManager == nil || plan.dnssecManager == nil {
		return
	}
	if handler != nil {
		plan.upstreamManager.CountQueries(handler.metrics)
		handler.changeSettings(func() {
			handler.upstream = plan.upstreamManager.Client
			handler.loadBalancer = plan.upstreamManager.LoadBalancer
			handler.validator = plan.dnssecManager.Validator
			// Swap in the iterative resolver rebuilt from the reloaded
			// resolution.* / dnssec.enabled settings (F617): nil turns
			// iterative resolution off. In-flight queries finish on the old
			// resolver and every later one uses the new one. The fresh
			// validator's adapter starts without an iterative fetch path, so
			// it is wired to whichever resolver is now live.
			if plan.replaceIterative {
				handler.resolver = plan.iterative
			}
			plan.dnssecFetch.SetIterative(handler.resolver)
		})
	}
	if apiServer != nil {
		apiServer.
			WithUpstream(plan.upstreamManager.Client, plan.upstreamManager.LoadBalancer).
			WithDNSSEC(plan.dnssecManager.Validator)
	}
	if current != nil && current != plan.upstreamManager {
		current.Stop()
	}
}

func reloadSecurityPolicy(bl blocklistReloader, rpzEngine rpzReloader, logger *util.Logger) error {
	var errs []error
	if bl != nil {
		if err := bl.Reload(); err != nil {
			wrapped := fmt.Errorf("reloading blocklist: %w", err)
			logger.Warnf("Failed to reload blocklist: %v", err)
			errs = append(errs, wrapped)
		} else {
			stats := bl.Stats()
			logger.Infof("Reloaded blocklist with %d entries from %d files", stats.TotalBlocks, stats.Files)
		}
	}
	if rpzEngine != nil {
		if err := rpzEngine.Reload(); err != nil {
			wrapped := fmt.Errorf("reloading RPZ zones: %w", err)
			logger.Warnf("Failed to reload RPZ zones: %v", err)
			errs = append(errs, wrapped)
		} else {
			stats := rpzEngine.Stats()
			logger.Infof("Reloaded RPZ with %d rules from %d files", stats.TotalRules, stats.Files)
		}
	}
	return errors.Join(errs...)
}

func reloadSecurityComponents(cfg *config.Config, current *SecurityManager, handler *integratedHandler, apiServer *api.Server, logger *util.Logger) (*SecurityManager, *SecurityManagerResult, error) {
	previous := &SecurityManagerResult{}
	if current != nil {
		previous = current.Result()
	}
	next, err := newSecurityManager(cfg, logger, previous)
	if err != nil {
		return nil, nil, err
	}
	result := next.Result()
	if handler != nil {
		handler.changeSettings(func() {
			handler.security.Blocklist = result.Blocklist
			handler.security.RPZEngine = result.RPZEngine
			handler.security.GeoEngine = result.GeoEngine
			handler.security.DNS64Synth = result.DNS64Synth
			handler.security.ACLChecker = result.ACLChecker
			handler.security.RecursionPolicy = result.RecursionPolicy
			handler.security.RateLimiter = result.RateLimiter
			handler.security.RRL = result.RRL
		})
	}
	if apiServer != nil {
		apiServer.
			WithBlocklist(result.Blocklist).
			WithRPZ(result.RPZEngine).
			WithGeoDNS(result.GeoEngine).
			WithACL(result.ACLChecker).
			WithAccessPolicy(result.RecursionPolicy, result.AccessPolicyFile).
			WithRateLimiter(result.RateLimiter).
			WithRRL(result.RRL).
			WithDNS64(result.DNS64Synth).
			WithRuntimeOverrides(config.RuntimeOverridesFile(cfg.Storage.DataDir))
	}
	if current != nil {
		current.Stop()
	}
	return next, result, nil
}

func loadReloadConfig(path string) (*config.Config, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("config file %s not accessible: %w", path, err)
	}
	cfg, err := loadConfig(path)
	if err != nil {
		return nil, fmt.Errorf("failed to load config: %w", err)
	}
	if err := validateRuntimeAssets(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func storeReloadConfig(path string, cfgMu *sync.RWMutex, cfgRef **config.Config) (*config.Config, error) {
	newCfg, err := loadReloadConfig(path)
	if err != nil {
		return nil, err
	}
	storeLoadedConfig(newCfg, cfgMu, cfgRef)
	return newCfg, nil
}

func storeLoadedConfig(newCfg *config.Config, cfgMu *sync.RWMutex, cfgRef **config.Config) {
	cfgMu.Lock()
	*cfgRef = newCfg
	cfgMu.Unlock()
}

func commitLoadedConfig(newCfg *config.Config, cfgMu *sync.RWMutex, cfgRef **config.Config, handler *integratedHandler) {
	storeLoadedConfig(newCfg, cfgMu, cfgRef)
	if handler != nil {
		handler.changeSettings(func() {
			handler.config = newCfg
			// idna.enabled; the IDNA profile options are read per request from
			// handler.config (F620/F621).
			handler.idnaEnabled = newCfg.IDNA.Enabled
		})
	}
}

// main is the process entry point. All real logic lives in MainDispatch
// so it can be tested without invoking os.Exit.
func main() {
	os.Exit(MainDispatch(os.Args, os.Stdout, os.Stderr))
}

// MainDispatch parses the given arg slice, dispatches to the right
// sub-command, and returns a process exit code. main() is now just a
// thin wrapper so tests can exercise every flag combination without
// terminating the test binary via os.Exit.
func MainDispatch(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("nothingdns", flag.ContinueOnError)
	fs.SetOutput(stderr)

	cfgPath := fs.String("config", "", "path to configuration file")
	validateCfg := fs.Bool("validate-config", false, "validate config and exit")
	validateProdFlag := fs.Bool("validate-production-config", false, "validate production config and exit")
	showHelp := fs.Bool("help", false, "show help")
	showHelpShort := fs.Bool("h", false, "show help")
	showVersion := fs.Bool("version", false, "show version")

	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	explicitConfig := *cfgPath != ""
	if !explicitConfig {
		*cfgPath = defaultConfigPath(localConfigPath, systemConfigPath)
	}

	if *validateCfg {
		if err := validateConfigOnly(*cfgPath); err != nil {
			fmt.Fprintf(stderr, "Config validation failed: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "Config file %s is valid\n", *cfgPath)
		return 0
	}

	if *validateProdFlag {
		if err := validateProductionConfigOnly(*cfgPath); err != nil {
			fmt.Fprintf(stderr, "Production config validation failed: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "Production config file %s is valid\n", *cfgPath)
		return 0
	}

	if *showHelp || *showHelpShort {
		printHelpTo(stdout)
		return 0
	}

	if *showVersion {
		fmt.Fprintf(stdout, "%s version %s\n", Name, util.Version)
		return 0
	}

	// loadConfig falls back to the built-in defaults when the file is missing.
	// That is for running without any configuration: a file that was asked for
	// and is not there must not become a server without its zones and ACL (F977).
	if _, err := os.Stat(*cfgPath); os.IsNotExist(err) {
		if explicitConfig {
			fmt.Fprintf(stderr, "Error: loading config: %v\n", err)
			return 1
		}
		fmt.Fprintf(stderr, "Warning: no configuration file (%s or %s); using the built-in defaults\n", localConfigPath, systemConfigPath)
	}

	*configPath = *cfgPath
	if err := run(); err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return 1
	}
	return 0
}

// defaultConfigPath is the configuration used without -config: config.yaml in
// the working directory or else the system-wide file, the documented default
// that was never looked at (F978).
func defaultConfigPath(local, system string) string {
	if _, err := os.Stat(local); os.IsNotExist(err) {
		if _, err := os.Stat(system); err == nil {
			return system
		}
	}
	return local
}

// printHelpTo writes the help text to w. Mirrors the CLI behaviour.
func printHelpTo(w io.Writer) {
	fmt.Fprintf(w, "Usage: nothingdns [options]\n\nOptions:\n")
	fmt.Fprintf(w, "  -config string\n        path to configuration file (default: config.yaml, then /etc/nothingdns/nothingdns.yaml)\n")
	fmt.Fprintf(w, "  -validate-config\n        validate configuration and exit\n")
	fmt.Fprintf(w, "  -validate-production-config\n        validate production configuration and exit\n")
	fmt.Fprintf(w, "  -version\n        print version and exit\n")
	fmt.Fprintf(w, "  -help, -h\n        show this help message\n")
}

func run() error {
	// Load configuration
	cfg, err := loadConfig(*configPath)
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}
	return runWithContext(context.Background(), cfg)
}

// runWithContext performs the full server lifecycle with the supplied
// context. Tests typically inject a signal via installFakeSignalHandler
// to drive shutdown cleanly without sending real OS signals. Production
// callers should use run() which seeds the context with context.Background().
func runWithContext(ctx context.Context, cfg *config.Config) error {
	var cfgMu sync.RWMutex

	// A SIGHUP that arrives before the server is ready is carried out once it
	// is; unhandled, the signal ends the process (F1033).
	earlyReload := make(chan os.Signal, 1)
	signal.Notify(earlyReload, syscall.SIGHUP)
	defer signal.Stop(earlyReload)

	// Initialize logger
	level := logLevelFromString(cfg.Logging.Level)
	format := logFormatFromString(cfg.Logging.Format)
	output, closeOutput, outputErr := openLogOutput(cfg.Logging.Output)
	defer closeOutput()
	logger := util.NewLogger(level, format, output)
	// Package-level util.Infof/Warnf callers (API, dashboard, config) must
	// honour the configured level, format and output too.
	prevDefaultLogger := util.GetDefaultLogger()
	util.SetDefaultLogger(logger)
	defer util.SetDefaultLogger(prevDefaultLogger) // runs before closeOutput
	if outputErr != nil {
		logger.Warnf("logging: %v; writing logs to stdout", outputErr)
	}
	logger.Infof("Starting %s v%s", Name, util.Version)

	// One process per data directory (F992), before anything is read from or
	// written to one: a refused start must leave the running server's files alone.
	dataLock, err := storage.LockDir(persistentZoneDBDir(cfg))
	if err != nil {
		return err
	}
	if dataLock != nil {
		defer dataLock.Close()
	}

	// Initialize cache manager
	cacheManager := NewCacheManager(cfg, logger)
	dnsCache := cacheManager.Cache

	// Load cache from persistent storage
	cacheManager.LoadCache()
	// Start periodic cache persistence
	cacheManager.StartPersistence(5 * time.Minute)
	// Stop is idempotent, so keep it as a lifecycle backstop as well as in
	// the graceful-shutdown sequence. Manager construction below can fail
	// after the persistence worker has started; without this defer each
	// failed startup leaves that worker running for the process lifetime.
	defer cacheManager.Stop()

	// Initialize upstream manager
	upstreamManager, err := NewUpstreamManager(cfg, logger)
	if err != nil {
		return fmt.Errorf("creating upstream manager: %w", err)
	}
	// Backstop every later startup error; Stop is idempotent because reload
	// and graceful shutdown may already have retired this initial manager.
	defer upstreamManager.Stop()
	client := upstreamManager.Client
	loadBalancer := upstreamManager.LoadBalancer

	// Initialize zone manager
	zoneManager, err := NewZoneManager(cfg, logger)
	if err != nil {
		return fmt.Errorf("creating zone manager: %w", err)
	}
	zones := zoneManager.Zones()
	zoneFiles := zoneManager.ZoneFiles()
	zoneSigners := zoneManager.Signers()
	zoneManagerInstance := zoneManager.Manager()
	kvPersistence := zoneManager.KVPersistence()

	// Initialize security manager
	securityManager, err := NewSecurityManager(cfg, logger)
	if err != nil {
		return fmt.Errorf("creating security manager: %w", err)
	}
	// Rate-limit components own cleanup goroutines; retire them on every
	// later startup failure as well as during the explicit shutdown path.
	defer securityManager.Stop()
	bl := securityManager.Result().Blocklist
	rpzEngine := securityManager.Result().RPZEngine
	geoEngine := securityManager.Result().GeoEngine
	dns64Synth := securityManager.Result().DNS64Synth
	aclChecker := securityManager.Result().ACLChecker
	rateLimiter := securityManager.Result().RateLimiter

	// Initialize metrics collector
	metricsCollector := metrics.New(metrics.Config{
		Enabled:   cfg.Metrics.Enabled,
		Bind:      cfg.Metrics.Bind,
		Path:      cfg.Metrics.Path,
		AuthToken: cfg.Metrics.AuthToken,
	})
	upstreamManager.CountQueries(metricsCollector)
	metricsCollector.SetUnsavedZones(func() int { return len(zoneManagerInstance.Unsaved()) })
	if err := metricsCollector.Start(); err != nil {
		if cfg.Metrics.Enabled {
			return fmt.Errorf("starting metrics server: %w", err)
		}
		logger.Warnf("Failed to start metrics server: %v", err)
	} else if cfg.Metrics.Enabled {
		logger.Infof("Metrics server listening on %s%s", cfg.Metrics.Bind, cfg.Metrics.Path)
	}

	// Initialize DNSSEC manager. Keep the fetch adapter: when the iterative
	// resolver is enabled below, it becomes the validator's fetch path
	// (mandatory in recursive-only deployments, which have no upstream).
	dnssecFetch := upstreamManager.Resolver()
	dnssecManager, err := NewDNSSECManager(cfg, dnssecFetch, logger)
	if err != nil {
		return fmt.Errorf("creating DNSSEC manager: %w", err)
	}
	validator := dnssecManager.Validator

	// Stop channel for graceful goroutine shutdown
	stopCh := make(chan struct{})

	// Server root context — cancelled on SIGINT/SIGTERM to tear down
	// in-flight queries before the process exits.
	serverCtx, cancelServer := context.WithCancel(context.Background())
	defer cancelServer() // Safe: deferred before any early return

	// metrics.pprof_bind: opt-in loopback-only pprof listener.
	if cfg.Metrics.PprofBind != "" {
		pprofAddr, err := startPprof(serverCtx, cfg.Metrics.PprofBind, logger)
		if err != nil {
			return fmt.Errorf("starting pprof listener: %w", err)
		}
		logger.Infof("pprof listening on http://%s/debug/pprof/", pprofAddr)
	}

	// Initialize cluster manager
	clusterManager, err := NewClusterManager(cfg, logger, dnsCache, metricsCollector, zoneManagerInstance)
	if err != nil {
		return fmt.Errorf("creating cluster manager: %w", err)
	}
	clusterMgr := clusterManager.Cluster

	// Initialize mDNS responder
	var mdnsResponder *mdns.Responder
	if cfg.MDNS.Enabled {
		mdnsConfig := mdns.Config{
			Enabled:     cfg.MDNS.Enabled,
			MulticastIP: cfg.MDNS.MulticastIP,
			Port:        cfg.MDNS.Port,
			HostName:    cfg.MDNS.HostName,
			Browser:     cfg.MDNS.Browser,
		}
		mdnsResponder = mdns.NewResponder(mdnsConfig, logger)
		if err := mdnsResponder.Start(); err != nil {
			return fmt.Errorf("starting mDNS responder: %w", err)
		} else {
			logger.Infof("mDNS responder started on %s:%d", mdnsConfig.MulticastIP, mdnsConfig.Port)
		}
		// mdns.hostname is what the responder answers for; nothing else
		// registers a name, so without this it never answered (F739).
		if ip, err := mdnsResponder.RegisterConfiguredHostname(); err != nil {
			logger.Warnf("mDNS: not announcing %s: %v", cfg.MDNS.HostName, err)
		} else if ip != nil {
			logger.Infof("mDNS: answering for %s with %s", cfg.MDNS.HostName, ip)
		}
	}

	// Initialize DSO manager
	var dsoManager *dso.Manager
	if cfg.DSO.Enabled {
		dsoConfig := dso.Config{
			Enabled:           cfg.DSO.Enabled,
			InactivityTimeout: parseDurationOrDefault(cfg.DSO.SessionTimeout, dso.DefaultInactivityTimeout),
			KeepaliveInterval: parseDurationOrDefault(cfg.DSO.HeartbeatInterval, dso.MinKeepaliveInterval),
			MaxSessions:       cfg.DSO.MaxSessions,
			MaxPayloadSize:    dso.DefaultMaxPayloadSize,
		}
		dsoManager = dso.NewManager(dsoConfig, logger)
		dsoManager.Start()
		logger.Info("DSO (DNS Stateful Operations) manager started")
	}

	// Set up cache invalidation callback for cluster sync
	if cfg.Cluster.Enabled && cfg.Cluster.CacheSync {
		cacheManager.SetInvalidateFunc(func(key string) {
			if err := clusterMgr.InvalidateCache([]string{key}); err != nil {
				logger.Debugf("Failed to broadcast cache invalidation: %v", err)
			}
		})
	}

	// Initialize transfer manager
	transferManager, err := NewTransferManager(cfg, zones, nil, logger)
	if err != nil {
		return fmt.Errorf("creating transfer manager: %w", err)
	}

	// Initialize auth store
	authUsers := make([]auth.User, len(cfg.Server.HTTP.Users))
	for i, u := range cfg.Server.HTTP.Users {
		authUsers[i] = auth.User{
			Username: u.Username,
			Password: u.Password,
			Role:     auth.Role(u.Role),
		}
		// Hash plaintext password and zero it from memory
		if authUsers[i].Password != "" {
			hash, err := auth.HashPasswordWithError(authUsers[i].Password, nil)
			if err != nil {
				return fmt.Errorf("hashing configured password for user %q: %w", authUsers[i].Username, err)
			}
			authUsers[i].Hash = hash
			authUsers[i].Password = strings.Repeat("\x00", len(authUsers[i].Password))
		}
		// Zero plaintext in the raw config struct as well
		cfg.Server.HTTP.Users[i].Password = strings.Repeat("\x00", len(cfg.Server.HTTP.Users[i].Password))
	}
	authStore, err := auth.NewStore(&auth.Config{
		Secret:             cfg.Server.HTTP.AuthSecret,
		Users:              authUsers,
		TokenExpiry:        auth.Duration{Duration: 24 * time.Hour},
		MaxSessionsPerUser: cfg.Server.HTTP.MaxSessionsPerUser, // L-N10
	})
	if err != nil {
		logger.Fatalf("Failed to initialize auth store: %v", err)
	}
	logger.Infof("Auth store initialized with %d users", len(cfg.Server.HTTP.Users))

	if usersFile := authUsersFile(cfg); usersFile != "" {
		loaded, err := authStore.EnableUsersFile(usersFile)
		if err != nil {
			logger.Fatalf("Failed to load users from %s: %v", usersFile, err)
		}
		logger.Infof("Runtime-managed users persisted in %s (%d loaded)", usersFile, loaded)
	} else {
		logger.Warnf("No server.http.users_file or storage.data_dir configured: users created from the dashboard or bootstrap endpoint are lost on restart")
	}
	if authStore.UsesAutoCreatedAdmin() {
		logger.Warnf("No users configured. A placeholder admin account with a random password was created; set a password via the localhost bootstrap endpoint (POST /api/v1/auth/bootstrap) before use.")
	}

	// Restore persistent tokens from file if configured. Validation
	// lives in cmd/nothingdns/helpers.validateAuthPersistenceConfig
	// so it's unit-testable (L-4).
	if err := validateAuthPersistenceConfig(cfg.Server.HTTP); err != nil {
		logger.Fatalf("%v", err)
	}
	if cfg.Server.HTTP.TokenPersistencePath != "" {
		authStore.SetTokenFilePath(cfg.Server.HTTP.TokenPersistencePath)
		if err := authStore.LoadTokensSigned(cfg.Server.HTTP.TokenPersistencePath); err != nil {
			logger.Warnf("Failed to load persisted tokens from %s: %v", cfg.Server.HTTP.TokenPersistencePath, err)
		} else {
			logger.Infof("Loaded session tokens from %s", cfg.Server.HTTP.TokenPersistencePath)
		}
	}

	// Warn if using legacy single-token auth without multi-user auth.
	// Since VULN-003 (CVE-2025-pending), the legacy token binds to the
	// role configured by `auth_token_role` (default: viewer). Reflect
	// the actual bound role in the warning so operators don't think
	// the token grants more than it does.
	if cfg.Server.HTTP.AuthToken != "" && len(cfg.Server.HTTP.Users) == 0 {
		boundRole := strings.ToLower(strings.TrimSpace(cfg.Server.HTTP.AuthTokenRole))
		if boundRole == "" {
			boundRole = "viewer"
		}
		if boundRole != "admin" && boundRole != "operator" && boundRole != "viewer" {
			boundRole = "viewer"
		}
		logger.Warnf("AUTH: Using legacy single-token auth (auth_token configured, no users). "+
			"All requests bearing this token are bound to role %q (set via auth_token_role; default \"viewer\"). "+
			"For per-user RBAC, configure multi-user auth via the `users` block.",
			boundRole)
	}

	// Initialize audit logger
	auditLogger, err := audit.NewAuditLogger(cfg.Logging.QueryLog, cfg.Logging.QueryLogFile)
	if err != nil {
		logger.Warnf("Failed to initialize audit logger: %v", err)
	} else if cfg.Logging.QueryLog {
		logger.Info("Query audit logging enabled")
	}

	// Initialize tracing (OpenTelemetry SDK). Disabled by default; when
	// enabled, spans are exported over OTLP/HTTP to cfg.Tracing.Endpoint
	// (or OTEL_EXPORTER_OTLP_* env vars) with W3C TraceContext propagation.
	var tracer *otel.Tracer
	if cfg.Tracing.Enabled && cfg.Tracing.Level == "none" {
		logger.Info("Tracing is off: tracing.level is none")
	} else if cfg.Tracing.Enabled {
		level := otel.LevelBasic
		if err := level.UnmarshalText([]byte(cfg.Tracing.Level)); err != nil {
			logger.Warnf("Invalid tracing level %q, defaulting to basic", cfg.Tracing.Level)
		}
		tracer = otel.NewTracer(otel.Config{
			Enabled:    true,
			Level:      level,
			SampleRate: cfg.Tracing.SampleRate,
			Endpoint:   cfg.Tracing.Endpoint,
		})
		logger.Infof("Tracing enabled (OTel SDK, sample_rate=%.2f, endpoint=%q)",
			cfg.Tracing.SampleRate, cfg.Tracing.Endpoint)
	}

	// Initialize DNS cookie jar (RFC 7873)
	var cookieJar *dnscookie.CookieJar
	if cfg.Cookie.Enabled {
		rotation := parseDurationOrDefault(cfg.Cookie.SecretRotation, 1*time.Hour)
		jar, err := dnscookie.NewCookieJar(rotation)
		if err != nil {
			return fmt.Errorf("failed to initialize DNS cookie jar: %w", err)
		}
		cookieJar = jar
		logger.Infof("DNS cookies enabled (secret rotation: %s)", rotation)
	}

	// Initialize split-horizon views
	var splitHorizon *filter.SplitHorizon
	var viewZones map[string]map[string]*zone.Zone
	if len(cfg.Views) > 0 {
		viewConfigs := make([]filter.ViewConfig, len(cfg.Views))
		for i, v := range cfg.Views {
			viewConfigs[i] = filter.ViewConfig{
				Name:         v.Name,
				MatchClients: v.MatchClients,
				ZoneFiles:    v.ZoneFiles,
			}
		}
		var shErr error
		splitHorizon, shErr = filter.NewSplitHorizon(viewConfigs)
		if shErr != nil {
			return fmt.Errorf("initializing split-horizon: %w", shErr)
		}

		viewZones = make(map[string]map[string]*zone.Zone)
		for _, v := range cfg.Views {
			vzMap := make(map[string]*zone.Zone)
			for _, zf := range v.ZoneFiles {
				vz, vzErr := loadZoneFile(zf)
				if vzErr != nil {
					return fmt.Errorf("loading zone file %q for view %q: %w", zf, v.Name, vzErr)
				}
				vzMap[vz.Origin] = vz
				logger.Infof("Loaded zone %s for view %s", vz.Origin, v.Name)
			}
			viewZones[v.Name] = vzMap
		}
		logger.Infof("Split-horizon enabled with %d views", len(cfg.Views))
	}

	// Initialize IDNA validator if enabled (RFC 5891)
	idnaEnabled := cfg.IDNA.Enabled
	logIDNASettings(cfg.IDNA, logger)
	logIgnoredUpstreamSettings(cfg.Upstream, logger)

	// Create DNS handler (needed for API server DoH support)
	handler := &integratedHandler{
		config:        cfg,
		logger:        logger,
		cache:         dnsCache,
		upstream:      client,
		loadBalancer:  loadBalancer,
		zones:         zones,
		zoneTree:      zone.BuildRadixTree(zones),
		zoneManager:   zoneManagerInstance,
		kvPersistence: kvPersistence,
		metrics:       metricsCollector,
		validator:     validator,
		zoneSigners:   zoneSigners,
		idnaEnabled:   idnaEnabled,
		cluster:       clusterMgr,
		splitHorizon:  splitHorizon,
		viewZones:     viewZones,
		auditLogger:   auditLogger,
		tracer:        tracer,
		nsecCache:     cache.NewNSECCache(10000),
		cookieJar:     cookieJar,
		mdnsResponder: mdnsResponder,
		dsoManager:    dsoManager,
		security: SecurityComponents{
			Blocklist:       bl,
			RPZEngine:       rpzEngine,
			GeoEngine:       geoEngine,
			DNS64Synth:      dns64Synth,
			ACLChecker:      aclChecker,
			RateLimiter:     rateLimiter,
			RRL:             securityManager.Result().RRL,
			RecursionPolicy: securityManager.Result().RecursionPolicy,
		},
		transfer: TransferComponents{
			AXFRServer:    transferManager.Result().AXFRServer,
			IXFRServer:    transferManager.Result().IXFRServer,
			NotifyHandler: transferManager.Result().NotifyHandler,
			DDNSHandler:   transferManager.Result().DDNSHandler,
			SlaveManager:  transferManager.Result().SlaveManager,
			Notifier:      transferManager.Result().Notifier,
			AXFRKeys:      transferManager.Result().AXFRKeys,
			SlaveKeys:     transferManager.Result().SlaveKeys,
		},
		zoneProvider: NewMultiZoneProvider(
			zones,
			zoneManagerInstance,
			kvPersistence,
			zone.BuildRadixTree(zones),
		).withSlaveZones(transferManager.Result().SlaveManager),
		serverCtx:    serverCtx,
		cancelServer: cancelServer,
	}
	handlerLogger = logger

	// cache.prefetch: the cache decides when an entry is due, the handler
	// re-resolves it (prefetch.go). A no-op while cache.prefetch is off.
	handler.wirePrefetch()

	// Wire zone mutations to query routing: after every zone mutation
	// (REST API, Raft apply, gossip), rebuild the radix tree and zone
	// provider so created/deleted zones are visible to DNS queries.
	// Compose with the existing mutation hook (KV persistence, installed
	// by NewZoneManager) instead of overwriting it.
	{
		prevHook := zoneManagerInstance.MutationHook()
		zoneManagerInstance.SetMutationHook(func(zoneName string, deleted bool) {
			if prevHook != nil {
				prevHook(zoneName, deleted)
			}
			handler.RebuildZoneTree()
		})
	}
	// Journal record edits for IXFR. It costs a disk write per edit, which
	// pays off for large zones, and only with a client that may transfer.
	if len(cfg.Transfer.AllowList) > 0 {
		zoneManagerInstance.SetEditHook(editJournalMinNames, func(zoneName string, edit zone.RecordEdit) {
			handler.recordZoneChange(zoneName, edit.OldSerial, edit.NewSerial, edit.Added, edit.Removed)
		})
	}
	// The cluster started above, so a boot-time Raft snapshot restore (and
	// any log entries applied since) mutated the zone manager before this
	// hook existed; rebuild once so routing reflects them (F399). This also
	// builds the signers of the view zones.
	handler.setSignedViewZones(viewZones)
	handler.RebuildZoneTree()

	// Initialize iterative recursive resolver if enabled (the reload path
	// rebuilds it with the same helper, F617).
	iterative, err := buildIterativeResolver(cfg, dnsCache, logger)
	if err != nil {
		return err
	}
	if iterative != nil {
		handler.resolver = iterative
		// Route the validator's chain fetches through the iterative resolver:
		// in recursive mode it is the authoritative fetch path (and the ONLY
		// one when no upstream is configured).
		dnssecFetch.SetIterative(handler.resolver)
	}

	// VULN-041: Warn if recursion is enabled without ACL rules but with explicit allow-unrestricted
	if cfg.Server.ACLAllowUnrestrictedRecursion && len(aclChecker.GetRules()) == 0 && securityManager.Result().RecursionPolicy.AllowAll() {
		logger.Warnf("SECURITY WARNING: Recursive resolver is enabled with no ACL rules but acl_allow_unrestricted_recursion=true. This configuration makes the server an OPEN RECURSIVE RESOLVER accessible from any IP. Only set acl_allow_unrestricted_recursion=true if you intentionally want to run an open resolver.")
	}

	// Share the zones mutex between handler, AXFR server, and DDNS handler
	// to prevent data races on the shared zones map
	transferManager.SetZonesMu(&handler.zonesMu)

	// ── Build hot-reload state (shared by the API callback and SIGHUP) ──
	reloadState := &reloadableState{
		cfg:             &cfg,
		cfgMu:           &cfgMu,
		securityManager: &securityManager,
		bl:              &bl,
		rpzEngine:       &rpzEngine,
		geoEngine:       &geoEngine,
		dns64Synth:      &dns64Synth,
		aclChecker:      &aclChecker,
		rateLimiter:     &rateLimiter,
		upstreamManager: &upstreamManager,
		dnssecManager:   &dnssecManager,
		client:          &client,
		loadBalancer:    &loadBalancer,
		validator:       &validator,
		zoneFiles:       &zoneFiles,
		zoneMgr:         zoneManagerInstance,
		handler:         handler,
		apiServer:       nil, // set below after apiServer is created
		logger:          logger,
		auditLog:        auditLogger,
	}

	// Initialize API server
	dashboardServer := dashboard.NewServer()
	dashboardServer.SetAllowedOrigins(cfg.Server.HTTP.AllowedOrigins)
	dashboardServer.SetAuthStore(authStore)
	dashboardServer.SetAuthToken(resolveDashboardBearer(cfg.Server.HTTP))
	dashboardServer.SetAuthTokenRole(cfg.Server.HTTP.AuthTokenRole)
	dashboardServer.SetZoneManager(zoneManagerInstance)
	httpConfig := effectiveHTTPConfig(cfg)
	// Feed per-query events into the dashboard (Query Log page + live stream).
	// With the HTTP server disabled nothing can read them (server.http.* is
	// restart-only), so skip building them for every query.
	if httpConfig.Enabled {
		handler.dashboardServer = dashboardServer
	}
	var apiServer *api.Server
	apiServer = api.NewServer(httpConfig, zoneManagerInstance, dnsCache, func() error {
		logger.Info("Reloading configuration via API...")
		return auditedReload(auditLogger, func() (int, error) {
			return reloadConfig(*configPath, reloadState)
		})
	}, handler, clusterMgr, dashboardServer).
		WithConfigGetter(func() *config.Config {
			cfgMu.RLock()
			c := cfg
			cfgMu.RUnlock()
			return c
		}).
		WithBlocklist(bl).
		WithUpstream(client, loadBalancer).
		WithACL(aclChecker).
		WithAccessPolicy(securityManager.Result().RecursionPolicy, securityManager.Result().AccessPolicyFile).
		WithAuth(authStore).
		WithDashboard(dashboardServer).
		WithMetrics(metricsCollector).
		WithDNSSEC(validator).
		WithTracer(tracer).
		WithZoneSigners(zoneSigners).
		WithRPZ(rpzEngine).
		WithGeoDNS(geoEngine).
		WithSlaveManager(transferManager.Result().SlaveManager).
		WithRateLimiter(rateLimiter).
		WithRRL(securityManager.Result().RRL).
		WithRuntimeOverrides(config.RuntimeOverridesFile(cfg.Storage.DataDir)).
		WithDNS64(dns64Synth).
		WithCookieControl(func(enabled bool) error {
			// The cookie jar holds the rotating server secret, so enabling
			// creates a fresh one and disabling drops it — clients simply stop
			// being challenged. handler.config is the same *Config the API
			// mutates through its config getter; set both so a reload that
			// only swaps unrelated sections keeps the toggle.
			var err error
			handler.changeSettings(func() {
				switch {
				case enabled && handler.cookieJar == nil:
					rotation := parseDurationOrDefault(handler.config.Cookie.SecretRotation, 1*time.Hour)
					jar, jarErr := dnscookie.NewCookieJar(rotation)
					if jarErr != nil {
						err = fmt.Errorf("initializing DNS cookie jar: %w", jarErr)
						return
					}
					handler.cookieJar = jar
					logger.Infof("DNS cookies enabled at runtime (secret rotation: %s)", rotation)
				case !enabled && handler.cookieJar != nil:
					handler.cookieJar = nil
					logger.Info("DNS cookies disabled at runtime")
				}
				handler.config.Cookie.Enabled = enabled
			})
			return err
		})
	reloadState.apiServer = apiServer // wire apiServer back into reload state
	// Signers appear and disappear with runtime zones (F722); the API server
	// reads its own reference to the map.
	handler.zoneSignersMu.Lock()
	handler.zoneSignersChanged = func(m map[string]*dnssec.Signer) { apiServer.WithZoneSigners(m) }
	apiServer.WithZoneSigners(handler.zoneSigners)
	handler.zoneSignersMu.Unlock()

	// Initialize ODoH (RFC 9230) if enabled
	if httpConfig.ODoHEnabled {
		odohConfig := buildODoHConfig(cfg, httpConfig)

		if cfg.ODoH.Enabled && cfg.ODoH.TargetURL != "" {
			// Running as ODoH proxy forwarding to external target
			odohConfig.TargetURL = cfg.ODoH.TargetURL
			odohConfig.ProxyURL = cfg.ODoH.ProxyURL
			odohProxy, err := odoh.NewObliviousProxy(odohConfig)
			if err != nil {
				return fmt.Errorf("creating ODoH proxy: %w", err)
			} else {
				logger.Infof("ODoH proxy configured (target: %s)", cfg.ODoH.TargetURL)
				apiServer = apiServer.WithODoH(odohProxy)
			}
		} else {
			// Running as ODoH target resolver with local DNS handler
			odohTarget, err := odoh.NewObliviousTarget(odohConfig, handler)
			if err != nil {
				return fmt.Errorf("creating ODoH target: %w", err)
			} else {
				logger.Infof("ODoH target configured (KEM=%d, KDF=%d, AEAD=%d)",
					odohConfig.HPKEKEM, odohConfig.HPKEKDF, odohConfig.HPKEAEAD)
				apiServer = apiServer.WithODoHTarget(odohTarget)
			}
		}
	}

	handler.publish() // queries can arrive from here on
	if err := apiServer.Start(); err != nil {
		if httpConfig.Enabled {
			return fmt.Errorf("starting API server: %w", err)
		}
		logger.Warnf("Failed to start API server: %v", err)
	} else if httpConfig.Enabled {
		logger.Infof("API server listening on %s", httpConfig.Bind)
		if httpConfig.DoHEnabled {
			logger.Infof("DoH endpoint enabled at %s", httpConfig.DoHPath)
		}
		if httpConfig.ODoHEnabled {
			logger.Infof("ODoH endpoint enabled at %s", httpConfig.ODoHPath)
		}
	}

	// ── Phase 2: Start DNS transport servers ───────────────────────────
	transports, err := startServers(cfg, handler, transferManager, logger)
	if err != nil {
		// Clean up already-started transports before returning the error.
		transports.stopAll(logger)
		return err
	}
	startStatsCollector(transports, metricsCollector, stopCh)
	go retryUnsavedZones(zoneManagerInstance, stopCh, unsavedZoneRetryInterval, logger)
	reloadState.setTransports(transports)
	go newSerialRenewer(cfg, handler, zoneManagerInstance, clusterMgr, logger).run(stopCh)

	// Notify on load (F568): now that the transports are listening, send
	// NOTIFY for every served zone so secondaries pick up changes made while
	// this primary was down. Asynchronous; cancelled by transferManager.Stop.
	transferManager.Result().Notifier.NotifyAll()

	// Setup signal handling — delegating to a package-level helper makes
	// the lifecycle overridable from tests (see main_test.go's
	// installFakeSignalHandler). Default: real OS signals.
	sigChan := setupSignalHandler()
	signal.Stop(earlyReload)

	// Capture proper goroutine baseline after all servers are running
	apiServer.SetGoroutineBaseline()

	logger.Info("Server started successfully")

	// Write PID file if configured
	if cfg.Server.PIDFile != "" {
		pidStr := fmt.Sprintf("%d\n", os.Getpid())
		if err := writePIDFile(cfg.Server.PIDFile, []byte(pidStr)); err != nil {
			logger.Warnf("Failed to write PID file %s: %v", cfg.Server.PIDFile, err)
		} else {
			logger.Infof("Wrote PID to %s", cfg.Server.PIDFile)
		}
	}

	// Send systemd notify if configured
	if cfg.Server.SystemdNotify != "" {
		if err := sdNotifySend(cfg.Server.SystemdNotify); err != nil {
			logger.Warnf("Failed to send systemd notify: %v", err)
		} else {
			logger.Infof("Sent systemd READY=1 to %s", cfg.Server.SystemdNotify)
		}
	}

	// Wait for signals or caller cancellation. A nil context is tolerated as
	// an uncancellable background context for defensive use by embedders.
	var ctxDone <-chan struct{}
	if ctx != nil {
		ctxDone = ctx.Done()
	}
	for {
		var sig os.Signal
		select {
		case sig = <-sigChan:
		case sig = <-earlyReload:
		case <-ctxDone:
			sig = syscall.SIGTERM
		}
		switch sig {
		case syscall.SIGINT, syscall.SIGTERM:
			logger.Info("Shutting down gracefully...")

			// Signal goroutines to stop
			close(stopCh)

			shutdownTimeout := parseDurationOrDefault(cfg.ShutdownTimeout, 30*time.Second)
			shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), shutdownTimeout)
			defer shutdownCancel()

			done := make(chan struct{})
			go func() {
				defer close(done)

				// Stop transport servers (UDP/TCP/TLS/DoQ/XoT)
				cancelServer() // Cancel in-flight queries before stopping transports
				transports.stopAll(logger)

				// Close upstream client and load balancer
				upstreamManager.Stop()

				// Stop metrics server
				if metricsCollector != nil {
					if err := metricsCollector.Stop(); err != nil {
						logger.Warnf("Failed to stop metrics collector cleanly: %v", err)
					}
				}

				// Drain dashboard/DoWS WebSocket clients before stopping the
				// API server. These connections are hijacked off the API
				// http.Server, so httpServer.Shutdown() does not track them;
				// without this they are abandoned rather than gracefully
				// closed, losing in-flight writes and leaking their goroutines.
				if dashboardServer != nil {
					dashboardServer.Stop()
				}

				// Stop API server
				if apiServer != nil {
					if err := apiServer.Stop(); err != nil {
						logger.Warnf("Failed to stop API server cleanly: %v", err)
					}
				}

				// Stop cluster manager
				clusterManager.Stop()

				// Stop transfer manager (slave manager, notify handler, DDNS handler)
				transferManager.Stop()
				// A SIGHUP may have replaced the DDNS handler (F583).
				if d := handler.currentDDNSHandler(); d != nil {
					d.Close()
				}

				// Nothing changes zones any more: last chance for a change
				// that could not be written so far (F1021).
				saveUnsavedZones(zoneManagerInstance, logger)
				if lost := zoneManagerInstance.Unsaved(); len(lost) > 0 {
					logger.Errorf("Zones with changes that could not be saved and ARE LOST now: %s", strings.Join(lost, ", "))
				}

				// Stop mDNS responder
				if mdnsResponder != nil {
					mdnsResponder.Stop()
				}

				// Stop DSO manager
				if dsoManager != nil {
					dsoManager.Stop()
				}

				// Stop security manager (rate limiter)
				securityManager.Stop()

				// Persist session tokens to file if configured
				if cfg.Server.HTTP.TokenPersistencePath != "" {
					if err := authStore.SaveTokensSigned(cfg.Server.HTTP.TokenPersistencePath); err != nil {
						logger.Warnf("Failed to persist tokens to %s: %v", cfg.Server.HTTP.TokenPersistencePath, err)
					}
				}

				// Stop cache manager (memory monitor)
				cacheManager.Stop()

				// Close audit logger
				if auditLogger != nil {
					auditLogger.Close()
				}

				// Last, so that a collector that does not answer can only
				// cost spans, not the steps above (F931).
				stopTracer(shutdownCtx, tracer, logger)
			}()

			select {
			case <-done:
				logger.Info("Server shutdown complete")
			case <-shutdownCtx.Done():
				logger.Warnf("Server shutdown timed out after %s", shutdownTimeout)
			}

			// Clean up PID file
			if cfg.Server.PIDFile != "" {
				if err := os.Remove(cfg.Server.PIDFile); err != nil && !os.IsNotExist(err) {
					logger.Warnf("Failed to remove PID file %s: %v", cfg.Server.PIDFile, err)
				}
			}

			return nil

		case syscall.SIGHUP:
			logger.Info("Received SIGHUP, reloading configuration...")
			err := auditedReload(auditLogger, func() (int, error) {
				return reloadConfig(*configPath, reloadState)
			})
			if err != nil {
				logger.Warnf("SIGHUP reload failed (keeping old config): %v", err)
			}
		}
	}
}

// loadConfig loads and validates the configuration file.
func loadConfig(path string) (*config.Config, error) {
	data, err := readLimitedFile(path, maxConfigFileSize)
	if err != nil {
		// If file doesn't exist, use defaults
		if os.IsNotExist(err) {
			cfg := config.DefaultConfig()
			return cfg, nil
		}
		return nil, err
	}

	cfg, err := config.UnmarshalYAML(string(data))
	if err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}

	// Validate configuration
	if errs := cfg.Validate(); len(errs) > 0 {
		for _, e := range errs {
			fmt.Fprintf(os.Stderr, "Config validation error: %s\n", e)
		}
		return nil, fmt.Errorf("configuration validation failed: %d error(s)", len(errs))
	}

	applyRuntimeOverrides(cfg)

	return cfg, nil
}

// applyRuntimeOverrides layers the persisted dashboard/API changes
// (<storage.data_dir>/runtime_overrides.json) on top of the YAML config, so a
// setting an operator changed at runtime is not reverted by the next start or
// SIGHUP. Overrides win over the config file for the keys they carry.
//
// Resilience over strictness: a missing file is normal, and a corrupt or
// invalid one is logged and skipped rather than refusing to start — the server
// then runs on the config file alone, which is always the safer fallback.
func applyRuntimeOverrides(cfg *config.Config) {
	file := config.RuntimeOverridesFile(cfg.Storage.DataDir)
	if file == "" {
		return
	}
	overrides, err := config.LoadRuntimeOverrides(file)
	if err != nil {
		util.Warnf("config: ignoring runtime overrides file %s: %v (using the config file values)", file, err)
		return
	}
	if overrides == nil {
		return
	}

	// Section by section, so one unusable section (say an upstream list the
	// dashboard emptied) cannot discard every other stored setting. Each
	// section is applied to a copy and validated before it is committed.
	applied := 0
	for _, section := range []struct {
		name  string
		patch *config.RuntimeOverrides
	}{
		{"logging", &config.RuntimeOverrides{Logging: overrides.Logging}},
		{"rrl", &config.RuntimeOverrides{RRL: overrides.RRL}},
		{"cache", &config.RuntimeOverrides{Cache: overrides.Cache}},
		{"resolution", &config.RuntimeOverrides{Resolution: overrides.Resolution}},
		{"dns64", &config.RuntimeOverrides{DNS64: overrides.DNS64}},
		{"cookie", &config.RuntimeOverrides{Cookie: overrides.Cookie}},
		{"upstream_servers", &config.RuntimeOverrides{UpstreamServers: overrides.UpstreamServers}},
	} {
		if *section.patch == (config.RuntimeOverrides{}) {
			continue // not overridden
		}
		patched := *cfg
		config.ApplyRuntimeOverrides(&patched, section.patch)
		if errs := patched.Validate(); len(errs) > 0 {
			util.Warnf("config: runtime override %q from %s is invalid (%s) — using the config file value",
				section.name, file, strings.Join(errs, "; "))
			continue
		}
		*cfg = patched
		applied++
	}
	if applied > 0 {
		util.Infof("Runtime overrides loaded from %s (%d section(s) override the config file)", file, applied)
	}
}

// loadZoneFile loads a single zone file.
func loadZoneFile(path string) (*zone.Zone, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	z, err := zone.ParseFile(path, f)
	if err != nil {
		return nil, err
	}
	if z == nil {
		return nil, fmt.Errorf("zone.ParseFile returned nil zone for %s", path)
	}
	for _, w := range z.Warnings {
		util.Warnf("zone: %s", w)
	}

	if err := z.Validate(); err != nil {
		return nil, fmt.Errorf("zone validation: %w", err)
	}

	return z, nil
}

// loadZoneSigner creates a DNSSEC signer for a zone from config.
func loadZoneSigner(z *zone.Zone, signingCfg config.SigningConfig) (*dnssec.Signer, error) {
	if !signingCfg.Enabled {
		return nil, nil
	}

	signerCfg := dnssec.DefaultSignerConfig()

	if signingCfg.SignatureValidity != "" {
		if d, err := time.ParseDuration(signingCfg.SignatureValidity); err == nil {
			signerCfg.SignatureValidity = d
		}
	}

	if signingCfg.NSEC3 != nil {
		signerCfg.NSEC3Enabled = true
		signerCfg.NSEC3Iterations = signingCfg.NSEC3.Iterations
		signerCfg.NSEC3OptOut = signingCfg.NSEC3.OptOut // F487
		if signingCfg.NSEC3.Salt != "" {
			salt, err := hex.DecodeString(signingCfg.NSEC3.Salt)
			if err != nil {
				return nil, fmt.Errorf("parsing NSEC3 salt: %w", err)
			}
			signerCfg.NSEC3Salt = salt
		}
	}

	signer := dnssec.NewSigner(z.Origin, signerCfg)

	for _, keyConfig := range signingCfg.Keys {
		if keyConfig.PrivateKey == "" {
			continue
		}

		key, err := loadConfiguredSigningKey(keyConfig)
		if err != nil {
			return nil, fmt.Errorf("loading private key %q: %w", keyConfig.PrivateKey, err)
		}
		if err := signer.AddKey(key); err != nil {
			return nil, fmt.Errorf("adding signing key %q: %w", keyConfig.PrivateKey, err)
		}
	}

	return signer, nil
}

func loadConfiguredSigningKey(keyConfig config.KeyConfig) (*dnssec.SigningKey, error) {
	if !protocol.IsAlgorithmSupported(keyConfig.Algorithm) {
		return nil, fmt.Errorf("unsupported algorithm: %d", keyConfig.Algorithm)
	}

	privKey, err := loadDNSSECPrivateKeyFile(keyConfig.PrivateKey, keyConfig.Algorithm)
	if err != nil {
		return nil, err
	}

	publicKey, err := dnssec.GeneratePublicKeyData(keyConfig.Algorithm, privKey)
	if err != nil {
		return nil, fmt.Errorf("generating DNSKEY public key: %w", err)
	}

	flags := uint16(protocol.DNSKEYFlagZone)
	isKSK := keyConfig.Type == "ksk"
	if isKSK {
		flags |= protocol.DNSKEYFlagSEP
	}

	dnskey := &protocol.RDataDNSKEY{
		Flags:     flags,
		Protocol:  3,
		Algorithm: keyConfig.Algorithm,
		PublicKey: publicKey,
	}
	keyTag := protocol.CalculateKeyTag(dnskey.Flags, dnskey.Algorithm, dnskey.PublicKey)

	return &dnssec.SigningKey{
		PrivateKey: privKey,
		DNSKEY:     dnskey,
		KeyTag:     keyTag,
		IsKSK:      isKSK,
		IsZSK:      !isKSK,
	}, nil
}

func loadDNSSECPrivateKeyFile(path string, algorithm uint8) (*dnssec.PrivateKey, error) {
	data, err := readLimitedFile(path, maxDNSSECPrivateKeyFileSize)
	if err != nil {
		return nil, err
	}
	return parseDNSSECPrivateKey(data, algorithm)
}

func readLimitedFile(path string, maxSize int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxSize {
		return nil, fmt.Errorf("file exceeds %d bytes", maxSize)
	}
	return data, nil
}

func writePIDFile(path string, data []byte) error {
	return util.AtomicWriteFile(path, data)
}

// parseDNSSECPrivateKey loads signing key material. The formats it accepts —
// BIND-style ".private" envelopes, PEM, and bare DER — live in one place so
// the daemon and dnsctl cannot disagree about them again; they used to, and
// the keys dnsctl generated were unloadable by the server as a result.
func parseDNSSECPrivateKey(data []byte, algorithm uint8) (*dnssec.PrivateKey, error) {
	return dnssec.ParsePrivateKeyFile(data, algorithm)
}

// validateConfigOnly loads and validates a configuration file without starting the server.
//
// Unlike loadConfig (which falls back to defaults when the path doesn't
// exist — handy at server start, but wrong here), this explicitly
// requires the file to be present. Otherwise `nothingdns -config
// /typo'd/path -validate-config` used to print "is valid" — the
// operator would think their config worked when the file isn't even
// being read.
func validateConfigOnly(path string) error {
	if _, err := os.Stat(path); err != nil {
		return fmt.Errorf("config file %s not accessible: %w", path, err)
	}
	cfg, err := loadConfig(path)
	if err != nil {
		return fmt.Errorf("failed to load config: %w", err)
	}
	if errs := cfg.Validate(); len(errs) > 0 {
		return fmt.Errorf("config validation failed: %s", strings.Join(errs, "; "))
	}
	if err := validateRuntimeAssets(cfg); err != nil {
		return err
	}
	// The server runs without these (F1034, F1035).
	for _, problem := range append(unusableURLs(cfg), unreadablePolicyFiles(cfg)...) {
		util.Warnf("%s", problem)
	}
	return nil
}

// unusableURLs lists the blocklist URLs that the server will not use.
func unusableURLs(cfg *config.Config) (problems []string) {
	if !cfg.Blocklist.Enabled {
		return nil
	}
	for _, url := range cfg.Blocklist.URLs {
		if err := blocklist.CheckURL(url); err != nil {
			problems = append(problems, fmt.Sprintf("blocklist: %s is NOT USED, correct or remove it: %v", url, err))
		}
	}
	return problems
}

// unreadablePolicyFiles lists the blocklist, RPZ and GeoIP files that the
// server would start without.
func unreadablePolicyFiles(cfg *config.Config) (problems []string) {
	check := func(section, file string, err error) {
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: file %s cannot be read, the server would run WITHOUT it: %v", section, file, err))
		}
	}
	if cfg.Blocklist.Enabled {
		for _, file := range cfg.Blocklist.Files {
			check("blocklist", file, blocklist.New(blocklist.Config{Enabled: true, Files: []string{file}, BaseDir: cfg.Blocklist.BaseDir}).Load())
		}
	}
	if cfg.RPZ.Enabled {
		files := append([]string(nil), cfg.RPZ.Files...)
		for _, zone := range cfg.RPZ.Zones {
			files = append(files, zone.File)
		}
		for _, file := range files {
			check("rpz", file, rpz.NewEngine(rpz.Config{Enabled: true, Files: []string{file}}).Load())
		}
	}
	if file := cfg.GeoDNS.MMDBFile; cfg.GeoDNS.Enabled && file != "" {
		check("geodns", file, geodns.NewEngine(geodns.Config{}).LoadMMDB(file))
	}
	return problems
}

func validateProductionConfigOnly(path string) error {
	if _, err := os.Stat(path); err != nil {
		return fmt.Errorf("config file %s not accessible: %w", path, err)
	}
	cfg, err := loadConfig(path)
	if err != nil {
		return fmt.Errorf("failed to load config: %w", err)
	}
	if errs := cfg.ValidateProduction(); len(errs) > 0 {
		return fmt.Errorf("production config validation failed: %s", strings.Join(errs, "; "))
	}
	if errs := unreadablePolicyFiles(cfg); len(errs) > 0 {
		return fmt.Errorf("production config validation failed: %s", strings.Join(errs, "; "))
	}
	for _, problem := range unusableURLs(cfg) {
		util.Warnf("%s", problem)
	}
	if err := validateRuntimeAssets(cfg); err != nil {
		return err
	}
	return nil
}

func validateRuntimeAssets(cfg *config.Config) error {
	if cfg.DNSSEC.Enabled && cfg.DNSSEC.TrustAnchor != "" { // as at start (F991)
		if err := dnssec.NewTrustAnchorStoreWithBuiltIn().LoadFromFile(cfg.DNSSEC.TrustAnchor); err != nil {
			return fmt.Errorf("loading DNSSEC trust anchor file %s: %w", cfg.DNSSEC.TrustAnchor, err)
		}
	}
	zoneFiles, err := discoverStartupZoneFiles(cfg)
	if err != nil {
		return err
	}
	loadedZones := make([]*zone.Zone, 0, len(zoneFiles))
	for _, zoneFile := range zoneFiles {
		z, err := loadZoneFile(zoneFile)
		if err != nil {
			return fmt.Errorf("validating zone file %s: %w", zoneFile, err)
		}
		loadedZones = append(loadedZones, z)
	}
	if cfg.DNSSEC.Signing.Enabled { // independent of validation (F755)
		for _, z := range loadedZones {
			if _, err := loadZoneSigner(z, cfg.DNSSEC.Signing); err != nil {
				return fmt.Errorf("validating DNSSEC signer for %s: %w", z.Origin, err)
			}
		}
	}
	for _, view := range cfg.Views {
		for _, zoneFile := range view.ZoneFiles {
			z, err := loadZoneFile(zoneFile)
			if err != nil {
				return fmt.Errorf("validating zone file %s for view %s: %w", zoneFile, view.Name, err)
			}
			if _, err := loadZoneSigner(z, cfg.DNSSEC.Signing); err != nil {
				// The server runs then, and always has (F1019).
				util.Warnf("DNSSEC: zone %s in view %s is served UNSIGNED, cannot build its signer: %v", z.Origin, view.Name, err)
			}
		}
	}
	if cfg.Resolution.Recursive && cfg.Resolution.RootHints != "" {
		if _, err := loadRootHintsFile(cfg.Resolution.RootHints); err != nil {
			return fmt.Errorf("validating root hints file %s: %w", cfg.Resolution.RootHints, err)
		}
	}
	// Compile ACL rules so invalid CIDRs, unknown query types, and — most
	// importantly — unknown/typo'd actions (which would otherwise fail open at
	// runtime) are reported at validate-config time rather than silently
	// permitting traffic in production.
	if len(cfg.ACL) > 0 {
		if _, err := filter.NewACLChecker(cfg.ACL, true); err != nil {
			return fmt.Errorf("validating ACL rules: %w", err)
		}
	}
	return nil
}

// bindEntryToAddr turns a `server.bind` list entry into a listener
// address. The historical implementation always called
// net.JoinHostPort(entry, port), which silently wrapped an entry
// that already carried a port (e.g. ":15353" or "127.0.0.1:5353")
// into nonsense like "[:15353]:53" — UDP/TCP startup then failed
// with "lookup :15353" because the result was treated as an IPv6
// host. We now accept both forms: if the entry already parses as
// host:port we use it as-is; otherwise we treat it as a bare host
// and join it with the configured port. IPv6 literals must already
// be bracket-wrapped per RFC 3986 to disambiguate from host:port.
func bindEntryToAddr(entry string, port int) string {
	if _, _, err := net.SplitHostPort(entry); err == nil {
		return entry
	}
	// Strip outer brackets if a user supplied "[::1]" — JoinHostPort
	// would re-bracket and produce "[[::1]]:port".
	if len(entry) >= 2 && entry[0] == '[' && entry[len(entry)-1] == ']' {
		entry = entry[1 : len(entry)-1]
	}
	return net.JoinHostPort(entry, fmt.Sprintf("%d", port))
}

// sdNotifySend sends a READY notification to systemd via the unix
// datagram socket named in NOTIFY_SOCKET (or the explicit `socket`
// arg, which takes precedence).
func sdNotifySend(socket string) error {
	// Try NOTIFY_SOCKET environment variable first, then explicit path
	notifySocket := socket
	if notifySocket == "" {
		notifySocket = os.Getenv("NOTIFY_SOCKET")
	}
	if notifySocket == "" {
		return fmt.Errorf("no systemd notify socket configured")
	}

	conn, err := net.Dial("unixgram", notifySocket)
	if err != nil {
		return fmt.Errorf("dialing systemd socket: %w", err)
	}
	defer conn.Close()

	_, err = conn.Write([]byte("READY=1\n"))
	if err != nil {
		return fmt.Errorf("writing to systemd socket: %w", err)
	}
	return nil
}

func printHelp() {
	fmt.Printf(`%s - Zero-dependency DNS server

Usage: %s [options]

Options:
  -config string
        Path to configuration file (default "/etc/nothingdns/nothingdns.yaml")
  -validate-config
        Validate configuration file and exit
  -validate-production-config
        Validate production configuration file and exit
  -version
        Show version and exit
  -help
        Show this help message and exit

Examples:
  # Start with default configuration
  %s

  # Start with custom configuration
  %s -config /path/to/config.yaml

  # Validate configuration
  %s -config /path/to/config.yaml -validate-config

  # Validate production configuration
  %s -config /path/to/config.yaml -validate-production-config

  # Show version
  %s -version

For more information, visit: https://github.com/nothingdns/nothingdns
`, Name, os.Args[0], os.Args[0], os.Args[0], os.Args[0], os.Args[0], os.Args[0])
}

// setupSignalHandler returns the channel that the wait-for-signals loop
// reads from. Production wires real OS signals into it; tests can
// replace it via installFakeSignalHandler. Each call returns a fresh
// channel.
func setupSignalHandler() <-chan os.Signal {
	if fakeSigCh != nil {
		return fakeSigCh
	}
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	return ch
}

// fakeSigCh is a process-wide swap point used by tests to bypass real OS
// signal delivery. Nil means "use real OS signals". Cleared after each
// test by installFakeSignalHandler.
var fakeSigCh chan os.Signal

// installFakeSignalHandler swaps setupSignalHandler's output for the
// supplied channel. Returns a restore function so tests can leave the
// state clean for subsequent runs.
func installFakeSignalHandler(ch chan os.Signal) func() {
	fakeSigCh = ch
	return func() { fakeSigCh = nil }
}
