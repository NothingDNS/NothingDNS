// NothingDNS — DNS transport server lifecycle.
//
// Extracts the transport-start and transport-shutdown sequences out of
// run() so the main function reads as three clear phases: init managers,
// start transports, handle signals.

package main

import (
	"crypto/tls"
	"fmt"
	"net"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/nothingdns/nothingdns/internal/config"
	"github.com/nothingdns/nothingdns/internal/quic"
	"github.com/nothingdns/nothingdns/internal/server"
	"github.com/nothingdns/nothingdns/internal/transfer"
	"github.com/nothingdns/nothingdns/internal/util"
	"github.com/nothingdns/nothingdns/internal/zone"
)

// servers holds all DNS transport server instances.
type servers struct {
	udp *server.UDPServer
	tcp *server.TCPServer
	// Listeners for additional server.bind / udp_bind / tcp_bind addresses
	// beyond the first (udp/tcp above).
	extraUDP []*server.UDPServer
	extraTCP []*server.TCPServer
	tls      *server.TLSServer
	doq      *quic.DoQServer
	xot      *transfer.XoTServer
	// Reloadable certificates of the DoT and DoQ listeners (F607/F608);
	// reloadCertificates re-reads them on SIGHUP.
	dotCerts *server.CertReloader
	doqCerts *server.CertReloader
}

// autoUDPListeners is the socket count chosen when server.udp_listeners is
// unset (0) on a multi-core Linux host. Measured: 4 sockets lift local
// authoritative UDP throughput about 50% over one; more add nothing
// (docs/PERFORMANCE.md).
const autoUDPListeners = 4

// effectiveUDPListeners resolves server.udp_listeners. An explicit value is
// used as-is (1 forces a single socket). 0 means auto: autoUDPListeners on
// Linux with at least 4 CPUs, where the kernel balances SO_REUSEPORT sockets,
// and a single socket elsewhere.
func effectiveUDPListeners(configured int, goos string, cpus int) int {
	if configured > 0 {
		return configured
	}
	if goos == "linux" && cpus >= autoUDPListeners {
		return autoUDPListeners
	}
	return 1
}

// startServers creates and starts the UDP, TCP, TLS (DoT), DoQ, and XoT
// transport servers based on the config. Returns the created servers or
// the partially-started set on error (so callers can shut them down).
func startServers(cfg *config.Config, handler *integratedHandler, transferMgr *TransferManager, logger *util.Logger) (*servers, error) {
	s := &servers{}

	udpAddrs := dnsListenAddrs(cfg.Server.UDPBind, cfg.Server.Bind, cfg.Server.Port)
	tcpAddrs := dnsListenAddrs(cfg.Server.TCPBind, cfg.Server.Bind, cfg.Server.Port)

	// UDP. udp_listeners>1 opens extra SO_REUSEPORT sockets on the same
	// address so reads are not stuck on one core (Linux balances them).
	udpListeners := effectiveUDPListeners(cfg.Server.UDPListeners, runtime.GOOS, runtime.NumCPU())
	firstUDP := true
	for _, addr := range udpAddrs {
		for n := 0; n < udpListeners; n++ {
			udp := server.NewUDPServerWithWorkers(addr, handler, cfg.Server.UDPWorkers)
			// 0 disables the transport per-IP cap (lock-free). Unset keeps the
			// built-in default so existing configs do not change behavior.
			if cfg.Server.UDPRatePerIPSet {
				udp.SetRateLimit(cfg.Server.UDPRatePerIP)
			}
			if err := udp.Listen(); err != nil {
				return s, fmt.Errorf("starting UDP server on %s: %w", addr, err)
			}
			if firstUDP {
				s.udp = udp
				firstUDP = false
			} else {
				s.extraUDP = append(s.extraUDP, udp)
			}
			go func() {
				if err := udp.Serve(); err != nil {
					logger.Errorf("UDP server error on %s: %v", addr, err)
				}
			}()
			logger.Infof("UDP server listening on %s", addr)
		}
	}

	// DSO (RFC 8490): one shared adapter serves both TCP and DoT — conn
	// keys are unique across listeners. Installed before Serve starts.
	var dsoAdapter *dsoConnAdapter
	if handler.dsoManager != nil {
		dsoAdapter = newDSOConnAdapter(handler.dsoManager, logger)
	}

	// TCP
	for i, addr := range tcpAddrs {
		tcp := server.NewTCPServerWithWorkers(addr, handler, cfg.Server.TCPWorkers)
		if dsoAdapter != nil {
			// Session creation still refuses plain TCP unless the DSO manager
			// was configured with AllowPlainTCP (RFC 8490 §5.1).
			tcp.SetDSOHandler(dsoAdapter)
		}
		if err := tcp.Listen(); err != nil {
			return s, fmt.Errorf("starting TCP server on %s: %w", addr, err)
		}
		if i == 0 {
			s.tcp = tcp
		} else {
			s.extraTCP = append(s.extraTCP, tcp)
		}
		go func() {
			if err := tcp.Serve(); err != nil {
				logger.Errorf("TCP server error on %s: %v", addr, err)
			}
		}()
		logger.Infof("TCP server listening on %s", addr)
	}

	// TLS (DoT)
	if cfg.Server.TLS.Enabled {
		if err := s.startTLS(cfg, handler, dsoAdapter, logger); err != nil {
			return s, err
		}
	}

	// DoQ (RFC 9250)
	if cfg.Server.QUIC.Enabled {
		if err := s.startDoQ(cfg, handler, logger); err != nil {
			return s, err
		}
	}

	// XoT (RFC 9103)
	if cfg.Server.XoT.Enabled {
		if err := s.startXoT(cfg, handler.zones, &handler.zonesMu, transferMgr, xotTransferSigner{h: handler}, logger); err != nil {
			return s, err
		}
	}

	return s, nil
}

// startTLS starts the DNS-over-TLS server.
func (s *servers) startTLS(cfg *config.Config, handler *integratedHandler, dsoAdapter *dsoConnAdapter, logger *util.Logger) error {
	tlsAddr := cfg.Server.TLS.Bind
	if tlsAddr == "" {
		tlsAddr = fmt.Sprintf(":%d", server.DefaultTLSPort)
	}

	certs, err := server.NewCertReloader(cfg.Server.TLS.CertFile, cfg.Server.TLS.KeyFile)
	if err != nil {
		return fmt.Errorf("loading TLS certificate: %w", err)
	}
	s.dotCerts = certs

	s.tls = server.NewTLSServer(tlsAddr, handler, dotTLSConfig(certs))
	if dsoAdapter != nil {
		s.tls.SetDSOHandler(dsoAdapter)
	}
	if err := s.tls.Listen(); err != nil {
		return fmt.Errorf("starting TLS server: %w", err)
	}
	go func() {
		if err := s.tls.Serve(); err != nil {
			logger.Errorf("TLS server error: %v", err)
		}
	}()
	logger.Infof("TLS server listening on %s (DoT)", tlsAddr)
	return nil
}

// startDoQ starts the DNS-over-QUIC server (RFC 9250).
func (s *servers) startDoQ(cfg *config.Config, handler *integratedHandler, logger *util.Logger) error {
	doqAddr := cfg.Server.QUIC.Bind
	if doqAddr == "" {
		doqAddr = fmt.Sprintf(":%d", quic.DefaultDoQPort)
	}

	certFile := cfg.Server.QUIC.CertFile
	keyFile := cfg.Server.QUIC.KeyFile
	// Fall back to TLS cert if QUIC-specific cert is not set
	if certFile == "" && cfg.Server.TLS.CertFile != "" {
		certFile = cfg.Server.TLS.CertFile
		keyFile = cfg.Server.TLS.KeyFile
	}
	if certFile == "" || keyFile == "" {
		return fmt.Errorf("QUIC enabled but cert_file/key_file not configured")
	}

	certs, err := server.NewCertReloader(certFile, keyFile)
	if err != nil {
		return fmt.Errorf("loading QUIC certificate: %w", err)
	}
	s.doqCerts = certs

	// Certificates stays empty so GetCertificate serves every handshake,
	// with or without SNI, from the reloadable holder (F608).
	quicTLSConfig := &tls.Config{
		GetCertificate: certs.GetCertificate,
		NextProtos:     []string{"doq"},
		MinVersion:     tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.CurveP256,
			tls.X25519,
		},
	}

	doqHandler := &doqHandlerAdapter{handler: handler}
	s.doq = quic.NewDoQServer(doqAddr, doqHandler, quicTLSConfig)
	if err := s.doq.Listen(); err != nil {
		return fmt.Errorf("starting DoQ server: %w", err)
	}
	go func() {
		if err := s.doq.Serve(); err != nil {
			logger.Errorf("DoQ server error: %v", err)
		}
	}()
	logger.Infof("DoQ server listening on %s (DNS over QUIC)", doqAddr)
	return nil
}

// startXoT starts the DNS Zone Transfer over TLS server (RFC 9103). zones is
// the handler's shared zones map and zonesMu the lock its writers hold
// (handler.zonesMu); the XoT server must read the map under that same lock
// (F448). signer signs the zones the server signs online (F869); nil: none.
func (s *servers) startXoT(cfg *config.Config, zones map[string]*zone.Zone, zonesMu *sync.RWMutex, transferMgr *TransferManager, signer transfer.TransferSigner, logger *util.Logger) error {
	xotAddr := cfg.Server.XoT.Bind
	if xotAddr == "" {
		xotAddr = fmt.Sprintf(":%d", 853)
	}

	xotConfig := &transfer.XoTConfig{
		CertFile:        cfg.Server.XoT.CertFile,
		KeyFile:         cfg.Server.XoT.KeyFile,
		CAFile:          cfg.Server.XoT.CAFile,
		ListenPort:      853,
		MinTLSVersion:   cfg.Server.XoT.MinTLSVersion,
		AllowedNetworks: cfg.Server.XoT.AllowedNetworks,
	}

	// Reuse TLS cert if XoT cert not specifically configured
	if xotConfig.CertFile == "" && cfg.Server.TLS.CertFile != "" {
		xotConfig.CertFile = cfg.Server.TLS.CertFile
		xotConfig.KeyFile = cfg.Server.TLS.KeyFile
	}
	if xotConfig.CertFile == "" || xotConfig.KeyFile == "" {
		return fmt.Errorf("XoT enabled but cert_file/key_file not configured")
	}

	var err error
	s.xot, err = transfer.NewXoTServer(zones, xotConfig, logger)
	if err != nil {
		return fmt.Errorf("creating XoT server: %w", err)
	}
	s.xot.SetZonesMu(zonesMu)
	s.xot.SetJournalStore(transferMgr.Result().JournalStore)
	s.xot.SetTransferSigner(signer)

	if err := s.xot.Serve(xotAddr); err != nil {
		return fmt.Errorf("starting XoT server: %w", err)
	}
	go s.xot.AcceptLoop()
	logger.Infof("XoT server listening on %s (DNS Zone Transfer over TLS, RFC 9103)", s.xot.Addr())
	return nil
}

// stopAll shuts down all transport servers. Each is stopped independently;
// failures are logged but do not prevent the remaining servers from
// shutting down.
func (s *servers) stopAll(logger *util.Logger) {
	for _, udp := range s.udpServers() {
		if err := udp.Stop(); err != nil {
			logger.Warnf("Failed to stop UDP server cleanly: %v", err)
		}
	}
	for _, tcp := range s.tcpServers() {
		if err := tcp.Stop(); err != nil {
			logger.Warnf("Failed to stop TCP server cleanly: %v", err)
		}
	}
	if s.tls != nil {
		if err := s.tls.Stop(); err != nil {
			logger.Warnf("Failed to stop TLS server cleanly: %v", err)
		}
	}
	if s.doq != nil {
		if err := s.doq.Stop(); err != nil {
			logger.Warnf("Failed to stop DoQ server cleanly: %v", err)
		}
	}
	if s.xot != nil {
		if err := s.xot.Close(); err != nil {
			logger.Warnf("Failed to close XoT server cleanly: %v", err)
		}
	}
}

// udpServers returns every running UDP listener.
func (s *servers) udpServers() []*server.UDPServer {
	if s.udp == nil {
		return nil
	}
	return append([]*server.UDPServer{s.udp}, s.extraUDP...)
}

// tcpServers returns every running TCP listener.
func (s *servers) tcpServers() []*server.TCPServer {
	if s.tcp == nil {
		return nil
	}
	return append([]*server.TCPServer{s.tcp}, s.extraTCP...)
}

// dnsListenAddrs resolves the listen addresses for one DNS transport:
// the transport-specific list (udp_bind / tcp_bind) wins, then server.bind,
// then ":port". Every entry is used — previously only the first was, so
// additional bind addresses were silently ignored.
//
// A wildcard entry (0.0.0.0, ::, or an empty host) already accepts traffic
// on every local address — Go opens it dual-stack — so any other entry on
// the same port would fail with "address already in use". Such entries are
// folded into the first wildcard for that port.
//
// Multi-homed / secondary /32 alias UDP source sticky-ness is handled by
// Linux IP_PKTINFO on the wildcard socket (see internal/server/udp_pktinfo*),
// not by expanding wildcards into per-IP listeners.
func dnsListenAddrs(explicit, bind []string, port int) []string {
	entries := explicit
	if len(entries) == 0 {
		entries = bind
	}
	if len(entries) == 0 {
		return []string{fmt.Sprintf(":%d", port)}
	}

	addrs := make([]string, 0, len(entries))
	for _, e := range entries {
		addrs = append(addrs, bindEntryToAddr(e, port))
	}

	wildcardPorts := make(map[string]bool)
	for _, a := range addrs {
		if host, p, err := net.SplitHostPort(a); err == nil && isWildcardHost(host) {
			wildcardPorts[p] = true
		}
	}

	out := make([]string, 0, len(addrs))
	seen := make(map[string]bool)
	wildcardUsed := make(map[string]bool)
	for _, a := range addrs {
		host, p, err := net.SplitHostPort(a)
		key := a
		if err == nil && wildcardPorts[p] {
			if !isWildcardHost(host) || wildcardUsed[p] {
				continue
			}
			wildcardUsed[p] = true
			key = "*:" + p
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, a)
	}
	return out
}

func isWildcardHost(host string) bool {
	if host == "" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsUnspecified()
}

// buildTLSConfig loads certFile/keyFile into a reloadable holder and
// returns the DoT tls.Config serving it.
func buildTLSConfig(certFile, keyFile string) (*tls.Config, error) {
	certs, err := server.NewCertReloader(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	return dotTLSConfig(certs), nil
}

// dotTLSConfig creates the DoT tls.Config. Certificates is left empty so
// crypto/tls asks GetCertificate on every handshake, with or without SNI
// (F607): the certificate comes from the in-memory holder, which SIGHUP
// reloads (reloadCertificates). Previously the pair was re-read from disk
// on each SNI handshake while clients without SNI kept the startup
// certificate until restart.
//
// ALPN "dot" is selected for clients that offer it: zone transfers over TLS
// require it (RFC 9103 §7.1), and dig refuses them otherwise. It is not set for
// the others, because crypto/tls would then refuse clients that only offer
// something else (F1040).
func dotTLSConfig(certs *server.CertReloader) *tls.Config {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.CurveP256,
			tls.X25519,
		},
		GetCertificate: certs.GetCertificate,
	}
	withALPN := cfg.Clone()
	withALPN.NextProtos = []string{"dot"}
	cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if slices.Contains(hello.SupportedProtos, "dot") {
			return withALPN, nil
		}
		return nil, nil
	}
	return cfg
}

// reloadCertificates re-reads the certificate files of every running TLS
// DNS listener — DoT, DoQ and XoT (whose CA file is re-read too) — for a
// SIGHUP/API reload (F611). A listener whose files fail to load keeps
// serving its previous certificate; the failure is logged. Certificate and
// CA file paths are fixed at startup.
func (s *servers) reloadCertificates(logger *util.Logger) {
	if s == nil {
		return
	}
	reload := func(name string, fn func() error) {
		if err := fn(); err != nil {
			if logger != nil {
				logger.Errorf("%s: certificate reload failed, keeping the previous certificate: %v", name, err)
			}
			return
		}
		if logger != nil {
			logger.Infof("%s: TLS certificate reloaded", name)
		}
	}
	if s.dotCerts != nil {
		reload("DoT", s.dotCerts.Reload)
	}
	if s.doqCerts != nil {
		reload("DoQ", s.doqCerts.Reload)
	}
	if s.xot != nil {
		reload("XoT", s.xot.ReloadTLS)
	}
}

// startStatsCollector launches a background goroutine that periodically
// reads transport stats and reports them to the metrics collector.
// Stops when stopCh is closed.
func startStatsCollector(srvs *servers, metricsCollector metricsTransport, stopCh <-chan struct{}) {
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				if metricsCollector != nil && srvs.udp != nil && srvs.tcp != nil {
					var us server.UDPServerStats
					for _, udp := range srvs.udpServers() {
						st := udp.Stats()
						us.PacketsReceived += st.PacketsReceived
						us.PacketsSent += st.PacketsSent
						us.Errors += st.Errors
					}
					var ts server.TCPServerStats
					for _, tcp := range srvs.tcpServers() {
						st := tcp.Stats()
						ts.ConnectionsAccepted += st.ConnectionsAccepted
						ts.ConnectionsClosed += st.ConnectionsClosed
						ts.MessagesReceived += st.MessagesReceived
						ts.Errors += st.Errors
					}
					metricsCollector.SetTransportStats(
						us.PacketsReceived, us.PacketsSent, us.Errors,
						ts.ConnectionsAccepted, ts.ConnectionsClosed, ts.MessagesReceived, ts.Errors,
					)
				}
			}
		}
	}()
}

// metricsTransport is the narrow interface for the stats collector.
type metricsTransport interface {
	SetTransportStats(
		udpRx, udpTx, udpErrors uint64,
		tcpConnAccepted, tcpConnClosed, tcpMsgRx, tcpErrors uint64,
	)
}
