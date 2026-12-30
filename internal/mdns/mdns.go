// Package mdns implements mDNS (RFC 6762) and DNS-SD (RFC 6763).
// Provides multicast DNS resolution for .local domains and service discovery.
package mdns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/util"
)

const (
	// Default multicast address for IPv4 mDNS
	DefaultMulticastIP = "224.0.0.251"

	// Default mDNS port
	DefaultPort = 5353

	// mDNS TTL values per RFC 6762
	DefaultTTL  = 120  // seconds - for most records
	HostnameTTL = 120  // seconds - for hostnames
	ServiceTTL  = 4500 // seconds - for service instances (75 minutes)
	PtrTTL      = 4500 // seconds - for PTR records

	// Probe interval and timeouts
	ProbeInterval = 250 * time.Millisecond
	ProbeTimeout  = 3 * time.Second
	AnnounceDelay = 1 * time.Second
)

// Service represents an mDNS service instance (DNS-SD).
type Service struct {
	InstanceName string            // Human-readable name (e.g., "My Printer")
	ServiceType  string            // Service type (e.g., "_http._tcp")
	Domain       string            // Usually "local"
	HostName     string            // Target hostname (e.g., "myprinter.local")
	Port         int               // Service port
	TXT          map[string]string // TXT record key-value pairs
	TTL          uint32
}

// FullServiceName returns the full DNS-SD service instance name.
func (s *Service) FullServiceName() string {
	return instanceEscaper.Replace(s.InstanceName) + "." + s.ServiceTypeName()
}

// ServiceTypeName returns the service type enumeration name.
func (s *Service) ServiceTypeName() string {
	return s.ServiceType + "." + strings.TrimSuffix(s.Domain, ".") + "."
}

var instanceEscaper = strings.NewReplacer(`\`, `\\`, `.`, `\.`)

// DNS-SD instances are one UTF-8 label, including any spaces or dots.
func (s *Service) instanceName() (*protocol.Name, error) {
	n := s.InstanceName
	if len(n) == 0 || len(n) > protocol.MaxLabelLength || !utf8.ValidString(n) || strings.ContainsAny(n, "\x00\r\n") {
		return nil, fmt.Errorf("invalid service instance %q", n)
	}
	suffix, err := protocol.ParseName(s.ServiceTypeName())
	if err != nil {
		return nil, err
	}
	defer suffix.Release()
	if len(n)+1+suffix.WireLength() > protocol.MaxNameLength {
		return nil, fmt.Errorf("service name too long")
	}
	return protocol.NewName(append([]string{n}, suffix.LabelsSlice()...), true), nil
}

// DNS equality folds only ASCII letters and ignores the final root dot.
func dnsKey(name string) string {
	b := []byte(strings.TrimSuffix(name, "."))
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// Keep the caller's spelling in announcements.
func registeredName[T any](entries map[string]T, name string) string {
	key := dnsKey(name)
	for existing := range entries {
		if dnsKey(existing) == key {
			return existing
		}
	}
	return name
}

func cloneService(s *Service) *Service {
	if s == nil {
		return nil
	}
	clone := *s
	if s.TXT != nil {
		clone.TXT = make(map[string]string, len(s.TXT))
		for k, v := range s.TXT {
			clone.TXT[k] = v
		}
	}
	return &clone
}

// Responder implements an mDNS responder for .local domains.
type Responder struct {
	// Configuration
	config Config

	// UDP connection for multicast
	conn *net.UDPConn

	// Services we advertise
	services   map[string]*Service
	servicesMu sync.RWMutex

	// Local hostnames we respond for
	hostnames   map[string]net.IP
	hostnamesMu sync.RWMutex

	// Cache for discovered services (browser mode)
	cache   *Cache
	cacheMu sync.RWMutex

	// Logger
	logger *util.Logger

	// Control channels
	lifecycleMu sync.Mutex
	stopCh      chan struct{}
	running     bool
	wg          sync.WaitGroup

	// Probe state for hostname claiming
	probedHostnames map[string]bool
	probeMu         sync.Mutex

	// Names being probed (lower-case, no trailing dot) and whether a
	// conflicting response arrived (RFC 6762 §8.1). probeMu is held across
	// the probe sleeps, so the receive path takes only probingMu.
	probing   map[string]bool
	probingMu sync.Mutex

	// Registrations (hostnames and services map keys) that Start has not yet
	// probed again; they are neither answered nor withdrawn until then.
	// Guarded by probingMu.
	pendingHosts    map[string]bool
	pendingServices map[string]bool

	// Per-source response rate limiter (anti-reflection/amplification).
	respLimiter *mdnsResponseRateLimiter
}

// Config holds mDNS responder configuration.
type Config struct {
	Enabled     bool
	MulticastIP string
	Port        int
	HostName    string
	Browser     bool // Enable service discovery
	Interface   *net.Interface
}

// DefaultConfig returns default mDNS configuration.
func DefaultConfig() Config {
	return Config{
		Enabled:     false,
		MulticastIP: DefaultMulticastIP,
		Port:        DefaultPort,
		HostName:    "",
		Browser:     false,
	}
}

// NewResponder creates a new mDNS responder.
func NewResponder(config Config, logger *util.Logger) *Responder {
	if config.MulticastIP == "" {
		config.MulticastIP = DefaultMulticastIP
	}
	if config.Port == 0 {
		config.Port = DefaultPort
	}

	return &Responder{
		config:          config,
		services:        make(map[string]*Service),
		hostnames:       make(map[string]net.IP),
		cache:           NewCache(),
		logger:          logger,
		probedHostnames: make(map[string]bool),
		probing:         make(map[string]bool),
		// 20 responses/sec per source with a burst of 40, up to 4096 tracked
		// sources — ample for legitimate link-local discovery, throttles a
		// spoofed-source reflection attempt.
		respLimiter: newMDNSResponseRateLimiter(20, 40, 4096),
	}
}

// Start starts the mDNS responder.
func (r *Responder) Start() error {
	if !r.config.Enabled {
		return nil
	}

	r.lifecycleMu.Lock()
	defer r.lifecycleMu.Unlock()
	if r.running {
		return nil
	}

	// Join multicast group
	addr := &net.UDPAddr{
		IP:   net.ParseIP(r.config.MulticastIP),
		Port: r.config.Port,
	}

	var (
		conn *net.UDPConn
		err  error
	)
	if r.config.Interface != nil {
		conn, err = net.ListenMulticastUDP("udp4", r.config.Interface, addr)
	} else {
		conn, err = net.ListenMulticastUDP("udp4", nil, addr)
	}
	if err != nil {
		return fmt.Errorf("failed to join multicast group: %w", err)
	}

	// Socket buffer tuning is best-effort; the responder can run with OS defaults.
	if err := conn.SetReadBuffer(65536); err != nil {
		util.Warnf("mDNS: failed to set read buffer: %v", err)
	}
	if err := conn.SetWriteBuffer(65536); err != nil {
		util.Warnf("mDNS: failed to set write buffer: %v", err)
	}

	stopCh := make(chan struct{})
	r.conn = conn
	r.stopCh = stopCh
	r.running = true

	// RFC 6762 §8: on startup, probe and announce every name registered
	// before Start (or kept across Stop), as for a new registration. They
	// are marked pending before the receive loop can answer for them.
	hosts, svcs := r.markRegisteredPending()

	// Start listeners
	r.wg.Add(2)
	go r.receiveLoop(conn, stopCh)
	go r.maintenanceLoop(stopCh)

	if len(hosts)+len(svcs) > 0 {
		r.wg.Add(1)
		go r.claimRegistered(stopCh, hosts, svcs)
	}

	if r.logger != nil {
		r.logger.Infof("mDNS responder started on %s:%d", r.config.MulticastIP, r.config.Port)
	}

	return nil
}

// Stop stops the mDNS responder.
func (r *Responder) Stop() {
	r.lifecycleMu.Lock()
	if !r.running {
		r.lifecycleMu.Unlock()
		return
	}

	stopCh := r.stopCh
	conn := r.conn
	r.stopCh = nil
	r.running = false

	close(stopCh)
	// Wait for every wg-tracked goroutine to exit BEFORE clearing or closing
	// the conn field. The send* path (sendMulticast and friends) reads r.conn
	// without taking lifecycleMu, so nil-ing it here raced with those readers.
	// sendMulticast cannot grab lifecycleMu itself to fix that: Stop holds the
	// mutex across this wg.Wait(), so a reader acquiring it here would
	// deadlock against the Wait. Clearing the field after the Wait orders every
	// reader (which lives inside a wg goroutine) before the write.
	r.wg.Wait()
	// RFC 6762 §10.1: on a clean shutdown, withdraw what was announced with
	// TTL-0 goodbyes so neighbours drop it now, not when it expires.
	r.sendGoodbyes()
	r.conn = nil
	if conn != nil {
		r.closeUDPConn(conn)
	}
	r.lifecycleMu.Unlock()

	if r.logger != nil {
		r.logger.Info("mDNS responder stopped")
	}
}

// RegisterService registers a service for advertisement.
func (r *Responder) RegisterService(svc *Service) error {
	if svc == nil {
		return fmt.Errorf("service is nil")
	}
	if svc.Domain == "" {
		svc.Domain = "local"
	}
	if svc.TTL == 0 {
		svc.TTL = ServiceTTL
	}
	stored := cloneService(svc)
	srv, err := serviceSRVRecord(stored, stored.TTL)
	if err != nil {
		return err
	}
	srv.Release()
	txt, err := serviceTXTRecord(stored, stored.TTL)
	if err != nil {
		return err
	}
	txt.Release()

	// Probe the name whose SRV/TXT records this service claims (RFC 6762
	// §8.1). HostName is only the SRV target, owned by that host.
	if err := r.probeName(stored.FullServiceName(), stored); err != nil {
		return fmt.Errorf("service name probe failed: %w", err)
	}

	r.servicesMu.Lock()
	delete(r.services, registeredName(r.services, stored.FullServiceName()))
	r.services[stored.FullServiceName()] = stored
	r.servicesMu.Unlock()

	// Send announcement, and the second one a second later (RFC 6762 §8.3)
	r.announceService(stored)
	r.announceAgain(func() {
		r.servicesMu.RLock()
		defer r.servicesMu.RUnlock()
		if r.services[stored.FullServiceName()] == stored {
			r.announceService(stored)
		}
	})

	if r.logger != nil {
		r.logger.Infof("mDNS: registered service %s", stored.FullServiceName())
	}

	return nil
}

// UnregisterService removes a service from advertisement.
func (r *Responder) UnregisterService(fullName string) {
	r.servicesMu.Lock()
	fullName = registeredName(r.services, fullName)
	svc := r.services[fullName]
	delete(r.services, fullName)
	r.servicesMu.Unlock()

	// Send goodbye packet (TTL=0)
	r.sendGoodbye(svc)

	if r.logger != nil {
		r.logger.Infof("mDNS: unregistered service %s", fullName)
	}
}

// RegisterHostname registers a local hostname with its IP address.
func (r *Responder) RegisterHostname(hostname string, ip net.IP) error {
	// Ensure hostname ends with .local
	if !strings.HasSuffix(dnsKey(hostname), ".local") {
		hostname = strings.TrimSuffix(hostname, ".") + ".local."
	}
	if ip.To16() == nil {
		return fmt.Errorf("invalid IP address")
	}
	name, err := protocol.ParseName(hostname)
	if err != nil {
		return err
	}
	name.Release()

	// Probe for conflicts
	if err := r.probeHostname(hostname); err != nil {
		return fmt.Errorf("hostname probe failed: %w", err)
	}

	r.hostnamesMu.Lock()
	storedIP := append(net.IP(nil), ip...)
	delete(r.hostnames, registeredName(r.hostnames, hostname))
	r.hostnames[hostname] = storedIP
	r.hostnamesMu.Unlock()

	// Announce hostname, and again a second later (RFC 6762 §8.3)
	r.announceHostname(hostname, storedIP)
	r.announceAgain(func() {
		r.hostnamesMu.RLock()
		defer r.hostnamesMu.RUnlock()
		if ip, ok := r.hostnames[hostname]; ok && ip.Equal(storedIP) {
			r.announceHostname(hostname, storedIP)
		}
	})

	return nil
}

// RegisterConfiguredHostname registers Config.HostName (".local" is added
// when missing) with the IPv4 address this host uses to reach the mDNS group,
// and returns that address. It does nothing when no hostname is configured.
func (r *Responder) RegisterConfiguredHostname() (net.IP, error) {
	if r.config.HostName == "" {
		return nil, nil
	}
	ip, err := outboundIPv4(net.JoinHostPort(r.config.MulticastIP, strconv.Itoa(r.config.Port)))
	if err != nil {
		return nil, fmt.Errorf("finding the address to announce for %s: %w", r.config.HostName, err)
	}
	hostname := r.config.HostName
	if !strings.HasSuffix(hostname, ".") {
		hostname += "."
	}
	if !strings.HasSuffix(strings.ToLower(hostname), ".local.") {
		hostname = strings.TrimSuffix(hostname, ".") + ".local."
	}
	if err := r.RegisterHostname(hostname, ip); err != nil {
		return nil, err
	}
	return ip, nil
}

// outboundIPv4 returns the local IPv4 address the routing table picks for
// dst. A UDP "dial" sends nothing; it only binds the socket.
func outboundIPv4(dst string) (net.IP, error) {
	c, err := net.Dial("udp4", dst)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	addr, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok || addr.IP.To4() == nil {
		return nil, fmt.Errorf("no IPv4 address towards %s", dst)
	}
	return addr.IP.To4(), nil
}

// BrowseServices initiates a service discovery browse for a service type.
func (r *Responder) BrowseServices(serviceType string) ([]*Service, error) {
	if !r.config.Browser {
		return nil, fmt.Errorf("browser mode not enabled")
	}

	// Send PTR query for service type
	query := fmt.Sprintf("%s.local.", serviceType)
	r.sendQuery(query, protocol.TypePTR)

	// Return cached results
	return r.cache.GetServices(serviceType), nil
}

// GetCachedService returns a cached service by full name.
func (r *Responder) GetCachedService(fullName string) *Service {
	return r.cache.Get(fullName)
}

// receiveLoop handles incoming mDNS packets.
func (r *Responder) receiveLoop(conn *net.UDPConn, stopCh <-chan struct{}) {
	defer r.wg.Done()

	buf := make([]byte, 65536)
	for {
		select {
		case <-stopCh:
			return
		default:
		}

		if !r.setReceiveDeadline(conn, time.Now().Add(100*time.Millisecond)) {
			return
		}
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			if r.logger != nil {
				r.logger.Debugf("mDNS receive error: %v", err)
			}
			continue
		}

		r.handlePacket(buf[:n], src)
	}
}

type mdnsDeadlineSetter interface {
	SetReadDeadline(time.Time) error
}

type mdnsCloser interface {
	Close() error
}

func (r *Responder) setReceiveDeadline(conn mdnsDeadlineSetter, deadline time.Time) bool {
	if err := conn.SetReadDeadline(deadline); err != nil {
		if r.logger != nil {
			r.logger.Debugf("mDNS receive deadline error: %v", err)
		}
		return false
	}
	return true
}

func (r *Responder) closeUDPConn(conn mdnsCloser) {
	if err := conn.Close(); err != nil && r.logger != nil {
		r.logger.Warnf("mDNS UDP close error: %v", err)
	}
}

// handlePacket processes an mDNS packet.
func (r *Responder) handlePacket(data []byte, src *net.UDPAddr) {
	// Parse DNS message
	if len(data) < 12 {
		return
	}

	// Check if query or response using header flags
	flags := binary.BigEndian.Uint16(data[2:4])
	isResponse := (flags & 0x8000) != 0

	if isResponse {
		// A response naming a name being probed is a conflict whether or
		// not this host browses (RFC 6762 §8.1).
		r.noteProbeConflicts(data)
		if r.config.Browser {
			// Process response for service discovery
			r.handleResponse(data, src)
		}
	} else {
		// Process query and send response
		r.handleQuery(data, src)
	}
}

// handleQuery processes an mDNS query and sends a response if applicable.
// Per RFC 6762 §6 the responder matches a query against its records by
// comparing each Question's owner name (case-insensitive, RFC 1035 §2.3.3)
// against the registered hostname/service. Earlier code did a raw byte-level
// substring match on the wire bytes — that produced coincidental matches on
// crafted payloads and could be spoofed by an off-link attacker.
func (r *Responder) handleQuery(data []byte, src *net.UDPAddr) {
	// Anti-reflection: throttle responses per source IP so a spoofed query
	// source can't turn the responder into an amplifier.
	if r.respLimiter != nil && src != nil && !r.respLimiter.allow(src.IP.String(), time.Now()) {
		return
	}

	msg, err := protocol.UnpackMessage(data)
	if err != nil {
		return
	}
	defer msg.Release()
	if len(msg.Questions) == 0 {
		return
	}

	// Collect the questions once, names lower-cased and stripped of any
	// trailing dot, so the inner loops do not repeat the work.
	type mdnsQuestion struct {
		name  string
		qtype uint16
	}
	qs := make([]mdnsQuestion, 0, len(msg.Questions))
	unicast := true
	for _, q := range msg.Questions {
		if q == nil || q.Name == nil {
			continue
		}
		// RFC 6762 §6: the record class must match the question class
		// unless that is ANY; every record here is class IN.
		if c := q.QClass &^ 0x8000; c != protocol.ClassIN && c != protocol.ClassANY {
			continue
		}
		qs = append(qs, mdnsQuestion{dnsKey(q.Name.EscapedString()), q.QType})
		// RFC 6762 §5.4: the top bit of the class asks for a unicast reply.
		if q.QClass&0x8000 == 0 {
			unicast = false
		}
	}
	if len(qs) == 0 {
		return
	}

	// RFC 6762 §6.7: a query whose source port is not the mDNS port comes
	// from a legacy (one-shot) resolver, which matches the reply by ID and
	// Question. Such replies MUST echo the query ID and repeat the Question.
	var lq *legacyQuery
	if src != nil && src.Port != r.config.Port {
		lq = &legacyQuery{id: msg.Header.ID, questions: msg.Questions}
	}
	// RFC 6762 §6: an mDNS query is answered on the multicast group, so every
	// host's cache learns the answer, unless it asked for a unicast reply;
	// legacy queries are answered by unicast.
	dst := src
	if lq == nil && !unicast {
		dst = &net.UDPAddr{IP: net.ParseIP(r.config.MulticastIP), Port: r.config.Port}
	}

	// Hostname queries: exact match on (lower-case, no trailing dot).
	r.hostnamesMu.RLock()
	for hostname, ip := range r.hostnames {
		if r.isPending(false, hostname) {
			continue
		}
		host := dnsKey(hostname)
		// The address type that answers: A for IPv4, AAAA for IPv6. An
		// AAAA question for an IPv4-only host gets no A record.
		have := uint16(protocol.TypeAAAA)
		if ip.To4() != nil {
			have = protocol.TypeA
		}
		for _, q := range qs {
			if q.name == host && (q.qtype == have || q.qtype == protocol.TypeANY) {
				r.sendHostnameResponse(hostname, ip, dst, lq)
				break
			}
		}
	}
	r.hostnamesMu.RUnlock()

	// Service queries: match either the service type
	// (e.g. "_http._tcp.local") or the full service instance name.
	// The wire name for the type is ServiceTypeName() — the enumeration name
	// built from ServiceType plus Domain (RFC 6763 §9.1). Matching the bare
	// ServiceType instead compared against a non-resolvable "_http._tcp", so
	// the standard service-type browse never matched anything.
	r.servicesMu.RLock()
	for key, svc := range r.services {
		if r.isPending(true, key) {
			continue
		}
		stype := dnsKey(svc.ServiceTypeName())
		full := dnsKey(svc.FullServiceName())
		for _, q := range qs {
			if q.name == stype || q.name == full {
				r.sendServiceResponse(svc, dst, lq)
				break
			}
		}
	}
	r.servicesMu.RUnlock()
}

// handleResponse processes an mDNS response for service discovery.
func (r *Responder) handleResponse(data []byte, src *net.UDPAddr) {
	// Parse response and cache discovered services
	if !r.config.Browser {
		return
	}

	// Extract and cache service info
	r.cacheMu.Lock()
	defer r.cacheMu.Unlock()

	// Simplified: parse SRV, TXT, A, AAAA records from response
	// and update cache
}

// queryMatches and queryMatchesService were removed in favour of full
// wire-format parsing inside handleQuery. The old implementations ran
// strings.Contains over raw wire bytes, which produced coincidental
// matches and could be spoofed by an off-link attacker who knew the
// hostname/service string. Keep no shim — call sites have been updated.

// legacyUnicastTTL caps the TTL of legacy unicast answers (RFC 6762 §6.7).
const legacyUnicastTTL = 10

// legacyQuery carries what a legacy unicast reply must echo (RFC 6762 §6.7).
// nil means an ordinary mDNS response or announcement.
type legacyQuery struct {
	id        uint16
	questions []*protocol.Question
}

// sendReply sends msg to dst, first echoing the legacy query's ID and
// Question section when lq is non-nil (RFC 6762 §6.7).
func (r *Responder) sendReply(msg *protocol.Message, dst *net.UDPAddr, lq *legacyQuery) {
	if lq != nil {
		msg.Header.ID = lq.id
		// RFC 6762 §6.7: legacy unicast answers carry TTL <= 10 s, so a
		// one-shot resolver does not cache link-local data for long.
		for _, rr := range msg.Answers {
			rr.TTL = min(rr.TTL, legacyUnicastTTL)
		}
		for _, q := range lq.questions {
			if q != nil && q.Name != nil {
				msg.Questions = append(msg.Questions, q)
			}
		}
		msg.Header.QDCount = uint16(len(msg.Questions))
	} else {
		// RFC 6762 §10.2: responses to port 5353 set the cache-flush bit on
		// unique records, so peers drop rdata this host no longer has (an
		// old address after a change). Never on the shared DNS-SD PTR, and
		// never in legacy unicast replies (§6.7).
		for _, rr := range msg.Answers {
			if rr.Type != protocol.TypePTR {
				rr.Class |= cacheFlushBit
			}
		}
	}
	r.sendMulticast(msg, dst)
}

// cacheFlushBit is the top bit of an mDNS record's rrclass (RFC 6762 §10.2).
const cacheFlushBit = 0x8000

// sendHostnameResponse sends an A/AAAA record response for a hostname query.
func (r *Responder) sendHostnameResponse(hostname string, ip net.IP, dst *net.UDPAddr, lq *legacyQuery) {
	// For IPv4, send A record
	if ip4 := ip.To4(); ip4 != nil {
		r.sendARecord(hostname, ip4, dst, lq)
	} else {
		// For IPv6, send AAAA record
		r.sendAAAARecord(hostname, ip, dst, lq)
	}
}

// sendServiceResponse sends SRV, TXT, and PTR records for a service.
func (r *Responder) sendServiceResponse(svc *Service, dst *net.UDPAddr, lq *legacyQuery) {
	// The PTR (<type>.<domain> -> instance) is what a DNS-SD browse asks
	// for (RFC 6763 §4.1); SRV and TXT then resolve the instance.
	r.sendPTRRecord(svc, dst, lq)
	r.sendSRVRecord(svc, dst, lq)
	r.sendTXTRecord(svc, dst, lq)
}

// sendPTRRecord sends the service-type PTR record for a service instance.
func (r *Responder) sendPTRRecord(svc *Service, dst *net.UDPAddr, lq *legacyQuery) {
	rr, err := servicePTRRecord(svc, svc.TTL)
	if err != nil {
		return
	}
	msg := protocol.NewMessage(protocol.Header{
		ID:      0, // RFC 6762 §18.1: zero in multicast messages
		Flags:   protocol.NewResponseFlags(protocol.RcodeSuccess),
		QDCount: 0,
		ANCount: 1,
	})
	msg.Header.Flags.AA = true // RFC 6762 §18.4: mDNS responses MUST set AA
	msg.Answers = append(msg.Answers, rr)
	r.sendReply(msg, dst, lq)
}

// servicePTRRecord builds "<type>.<domain>. PTR <instance full name>".
func servicePTRRecord(svc *Service, ttl uint32) (*protocol.ResourceRecord, error) {
	target, err := svc.instanceName()
	if err != nil {
		return nil, err
	}
	return protocol.NewResourceRecord(svc.ServiceTypeName(), protocol.TypePTR, protocol.ClassIN, ttl,
		&protocol.RDataPTR{PtrDName: target})
}

// sendARecord sends an A record response.
func (r *Responder) sendARecord(name string, ip net.IP, dst *net.UDPAddr, lq *legacyQuery) {
	// Build DNS response message
	msg := protocol.NewMessage(protocol.Header{
		ID:      0, // RFC 6762 §18.1: zero in multicast messages
		Flags:   protocol.NewResponseFlags(protocol.RcodeSuccess),
		QDCount: 0,
		ANCount: 1,
	})
	msg.Header.Flags.AA = true // RFC 6762 §18.4: mDNS responses MUST set AA

	// Create A record data
	ip4 := ip.To4()
	if ip4 == nil {
		return // Not an IPv4 address
	}

	// Copy IPv4 bytes to [4]byte
	var addr4 [4]byte
	copy(addr4[:], ip4)

	rdata := &protocol.RDataA{Address: addr4}
	rr, err := protocol.NewResourceRecord(name, protocol.TypeA, protocol.ClassIN, DefaultTTL, rdata)
	if err != nil {
		return
	}
	msg.Answers = append(msg.Answers, rr)

	// Send the response
	r.sendReply(msg, dst, lq)
}

// sendAAAARecord sends an AAAA record response.
func (r *Responder) sendAAAARecord(name string, ip net.IP, dst *net.UDPAddr, lq *legacyQuery) {
	// Build DNS response message
	msg := protocol.NewMessage(protocol.Header{
		ID:      0, // RFC 6762 §18.1: zero in multicast messages
		Flags:   protocol.NewResponseFlags(protocol.RcodeSuccess),
		QDCount: 0,
		ANCount: 1,
	})
	msg.Header.Flags.AA = true // RFC 6762 §18.4: mDNS responses MUST set AA

	// Create AAAA record data
	var addr16 [16]byte
	copy(addr16[:], ip)

	rdata := &protocol.RDataAAAA{Address: addr16}
	rr, err := protocol.NewResourceRecord(name, protocol.TypeAAAA, protocol.ClassIN, DefaultTTL, rdata)
	if err != nil {
		return
	}
	msg.Answers = append(msg.Answers, rr)

	// Send the response
	r.sendReply(msg, dst, lq)
}

// sendSRVRecord sends an SRV record response.
func (r *Responder) sendSRVRecord(svc *Service, dst *net.UDPAddr, lq *legacyQuery) {
	// Build DNS response message
	msg := protocol.NewMessage(protocol.Header{
		ID:      0, // RFC 6762 §18.1: zero in multicast messages
		Flags:   protocol.NewResponseFlags(protocol.RcodeSuccess),
		QDCount: 0,
		ANCount: 1,
	})
	msg.Header.Flags.AA = true // RFC 6762 §18.4: mDNS responses MUST set AA

	rr, err := serviceSRVRecord(svc, svc.TTL)
	if err != nil {
		return
	}
	msg.Answers = append(msg.Answers, rr)

	// Send the response
	r.sendReply(msg, dst, lq)
}

// serviceSRVRecord builds the instance's SRV record (RFC 2782). The goodbye
// uses it too, so it repeats the announced rdata (RFC 6762 §10.1).
func serviceSRVRecord(svc *Service, ttl uint32) (*protocol.ResourceRecord, error) {
	if svc.Port < 0 || svc.Port > 65535 {
		return nil, fmt.Errorf("invalid service port %d", svc.Port)
	}
	if svc.HostName == "" {
		return nil, fmt.Errorf("missing SRV target")
	}
	target, err := protocol.ParseName(svc.HostName)
	if err != nil {
		return nil, err
	}
	owner, err := svc.instanceName()
	if err != nil {
		target.Release()
		return nil, err
	}
	return &protocol.ResourceRecord{Name: owner, Type: protocol.TypeSRV, Class: protocol.ClassIN, TTL: ttl, Data: &protocol.RDataSRV{Port: uint16(svc.Port), Target: target}}, nil
}

// sendTXTRecord sends a TXT record response.
func (r *Responder) sendTXTRecord(svc *Service, dst *net.UDPAddr, lq *legacyQuery) {
	// Build DNS response message
	msg := protocol.NewMessage(protocol.Header{
		ID:      0, // RFC 6762 §18.1: zero in multicast messages
		Flags:   protocol.NewResponseFlags(protocol.RcodeSuccess),
		QDCount: 0,
		ANCount: 1,
	})
	msg.Header.Flags.AA = true // RFC 6762 §18.4: mDNS responses MUST set AA

	rr, err := serviceTXTRecord(svc, svc.TTL)
	if err != nil {
		return
	}
	msg.Answers = append(msg.Answers, rr)

	// Send the response
	r.sendReply(msg, dst, lq)
}

// serviceTXTRecord builds the instance's TXT record from svc.TXT. The goodbye
// uses it too, so it repeats the announced rdata (RFC 6762 §10.1). Keys are
// sorted: map order varies per call, and every variant is a distinct record
// to a peer. A "txtvers" key goes first (RFC 6763 §6.7).
func serviceTXTRecord(svc *Service, ttl uint32) (*protocol.ResourceRecord, error) {
	keys := make([]string, 0, len(svc.TXT))
	seen := make(map[string]bool, len(svc.TXT))
	for k, v := range svc.TXT {
		if len(k)+1+len(v) > 255 {
			return nil, fmt.Errorf("TXT string exceeds 255 bytes")
		}
		if k == "" || strings.IndexFunc(k, func(c rune) bool { return c < 0x20 || c > 0x7e || c == '=' }) >= 0 {
			return nil, fmt.Errorf("invalid TXT key %q", k)
		}
		folded := strings.ToLower(k)
		if seen[folded] {
			return nil, fmt.Errorf("duplicate TXT key %q", k)
		}
		seen[folded] = true
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		vi, vj := strings.EqualFold(keys[i], "txtvers"), strings.EqualFold(keys[j], "txtvers")
		if vi != vj {
			return vi
		}
		return keys[i] < keys[j]
	})
	var txtStrings []string
	for _, k := range keys {
		txtStrings = append(txtStrings, k+"="+svc.TXT[k])
	}
	// Ensure non-empty TXT (RFC 6763 requires at least one string)
	if len(txtStrings) == 0 {
		txtStrings = []string{""}
	}
	owner, err := svc.instanceName()
	if err != nil {
		return nil, err
	}
	return &protocol.ResourceRecord{Name: owner, Type: protocol.TypeTXT, Class: protocol.ClassIN, TTL: ttl, Data: &protocol.RDataTXT{Strings: txtStrings}}, nil
}

// sendQuery sends an mDNS query.
func (r *Responder) sendQuery(name string, qtype uint16) {
	// Build mDNS query message
	q, err := protocol.NewQuestion(name, qtype, protocol.ClassIN)
	if err != nil {
		if r.logger != nil {
			r.logger.Debugf("mDNS: failed to create question for %s: %v", name, err)
		}
		return
	}

	r.sendQuestion(q)
}

func (r *Responder) sendQuestion(q *protocol.Question) {
	msg := protocol.NewMessage(protocol.Header{
		ID:      0, // RFC 6762 §18.1: zero in multicast messages
		Flags:   protocol.NewQueryFlags(),
		QDCount: 1,
	})
	msg.Questions = append(msg.Questions, q)

	// Send to multicast address
	multicastAddr := &net.UDPAddr{
		IP:   net.ParseIP(r.config.MulticastIP),
		Port: r.config.Port,
	}
	r.sendMulticast(msg, multicastAddr)
}

// sendGoodbye sends a goodbye packet (TTL=0) for a service's SRV, TXT and PTR
// records; the PTR is what DNS-SD browsers key their instance lists on.
func (r *Responder) sendGoodbye(svc *Service) {
	// A goodbye repeats each announced record's rdata with TTL 0 (RFC 6762
	// §10.1); peers match on the rdata, so placeholder data removes nothing.
	// Without a registered service nothing was announced.
	if svc == nil {
		return
	}
	msg := protocol.NewMessage(protocol.Header{
		ID:    0, // RFC 6762 §18.1: zero in multicast messages
		Flags: protocol.NewResponseFlags(protocol.RcodeSuccess),
	})
	msg.Header.Flags.AA = true // RFC 6762 §18.4: mDNS responses MUST set AA

	if srvRR, err := serviceSRVRecord(svc, 0); err == nil {
		msg.Answers = append(msg.Answers, srvRR)
	}
	if txtRR, err := serviceTXTRecord(svc, 0); err == nil {
		msg.Answers = append(msg.Answers, txtRR)
	}
	// The PTR goodbye makes browsers drop the instance.
	if ptrRR, err := servicePTRRecord(svc, 0); err == nil {
		msg.Answers = append(msg.Answers, ptrRR)
	}
	msg.Header.ANCount = uint16(len(msg.Answers))

	// Send to multicast address
	multicastAddr := &net.UDPAddr{
		IP:   net.ParseIP(r.config.MulticastIP),
		Port: r.config.Port,
	}
	r.sendMulticast(msg, multicastAddr)
}

// sendGoodbyes multicasts a TTL-0 goodbye for every registered hostname and
// service (RFC 6762 §10.1). The registrations themselves are kept.
func (r *Responder) sendGoodbyes() {
	r.hostnamesMu.RLock()
	for hostname, ip := range r.hostnames {
		// A name not yet probed again since Start was not announced.
		if !r.isPending(false, hostname) {
			r.sendHostnameGoodbye(hostname, ip)
		}
	}
	r.hostnamesMu.RUnlock()

	r.servicesMu.RLock()
	for key, svc := range r.services {
		if !r.isPending(true, key) {
			r.sendGoodbye(svc)
		}
	}
	r.servicesMu.RUnlock()
}

// sendHostnameGoodbye multicasts the hostname's address record, same rdata
// as announced, with TTL 0 (RFC 6762 §10.1).
func (r *Responder) sendHostnameGoodbye(hostname string, ip net.IP) {
	var (
		rtype uint16
		rdata protocol.RData
	)
	if ip4 := ip.To4(); ip4 != nil {
		rtype, rdata = protocol.TypeA, &protocol.RDataA{Address: [4]byte(ip4)}
	} else if ip16 := ip.To16(); ip16 != nil {
		rtype, rdata = protocol.TypeAAAA, &protocol.RDataAAAA{Address: [16]byte(ip16)}
	} else {
		return
	}
	rr, err := protocol.NewResourceRecord(hostname, rtype, protocol.ClassIN, 0, rdata)
	if err != nil {
		return
	}
	msg := protocol.NewMessage(protocol.Header{
		ID:      0, // RFC 6762 §18.1: zero in multicast messages
		Flags:   protocol.NewResponseFlags(protocol.RcodeSuccess),
		ANCount: 1,
	})
	msg.Header.Flags.AA = true // RFC 6762 §18.4: mDNS responses MUST set AA
	msg.Answers = append(msg.Answers, rr)
	r.sendMulticast(msg, &net.UDPAddr{IP: net.ParseIP(r.config.MulticastIP), Port: r.config.Port})
}

// sendMulticast sends a DNS message to the specified UDP address.
func (r *Responder) sendMulticast(msg *protocol.Message, dst *net.UDPAddr) {
	if r.conn == nil {
		return
	}

	// Pack the message to wire format
	buf := make([]byte, msg.WireLength())
	n, err := msg.Pack(buf)
	if err != nil {
		if r.logger != nil {
			r.logger.Debugf("mDNS: failed to pack message: %v", err)
		}
		return
	}

	// Write to multicast socket
	if _, err = writeUDPPacket(r.conn, buf[:n], dst); err != nil {
		if r.logger != nil {
			r.logger.Debugf("mDNS: failed to send multicast: %v", err)
		}
	}
}

type udpPacketWriter interface {
	WriteToUDP([]byte, *net.UDPAddr) (int, error)
}

func writeUDPPacket(conn udpPacketWriter, data []byte, dst *net.UDPAddr) (int, error) {
	n, err := conn.WriteToUDP(data, dst)
	if err != nil {
		return n, err
	}
	if n != len(data) {
		return n, io.ErrShortWrite
	}
	return n, nil
}

// announceService sends service announcement (unsolicited response).
func (r *Responder) announceService(svc *Service) {
	multicastAddr := &net.UDPAddr{
		IP:   net.ParseIP(r.config.MulticastIP),
		Port: r.config.Port,
	}
	r.sendServiceResponse(svc, multicastAddr, nil)
}

// announceHostname sends hostname announcement.
func (r *Responder) announceHostname(hostname string, ip net.IP) {
	multicastAddr := &net.UDPAddr{
		IP:   net.ParseIP(r.config.MulticastIP),
		Port: r.config.Port,
	}
	r.sendHostnameResponse(hostname, ip, multicastAddr, nil)
}

// probeHostname probes for hostname conflicts (RFC 6762 Section 8.1).
func (r *Responder) probeHostname(hostname string) error {
	return r.probeName(hostname, nil)
}

func (r *Responder) probeName(hostname string, svc *Service) error {
	r.probeMu.Lock()
	defer r.probeMu.Unlock()

	if r.probedHostnames[hostname] {
		return nil // Already probed
	}
	if conflict, _ := r.probeLocked(hostname, nil, svc); conflict {
		return fmt.Errorf("%s is already in use on the link", hostname)
	}
	r.probedHostnames[hostname] = true
	return nil
}

// reprobe probes name even if it was probed before, under one probeMu hold.
// It reports a conflict, and whether stopCh closed before the window ended.
func (r *Responder) reprobe(name string, stopCh <-chan struct{}, svc *Service) (conflict, stopped bool) {
	r.probeMu.Lock()
	defer r.probeMu.Unlock()
	delete(r.probedHostnames, name)
	conflict, stopped = r.probeLocked(name, stopCh, svc)
	if !conflict && !stopped {
		r.probedHostnames[name] = true
	}
	return conflict, stopped
}

// probeLocked sends the three probes for hostname and reports whether a
// conflicting response arrived, and whether stopCh (nil: never) closed first.
// The caller holds probeMu.
func (r *Responder) probeLocked(hostname string, stopCh <-chan struct{}, svc *Service) (conflict, stopped bool) {
	// RFC 6762 §8.1: from the first probe until 250 ms after the third,
	// any response with a record of that name, of any type, is a conflict
	// and the host MUST defer. Responses from before the first probe are
	// ignored, so the name is listed only now.
	key := dnsKey(hostname)
	r.probingMu.Lock()
	if r.probing == nil {
		r.probing = make(map[string]bool)
	}
	r.probing[key] = false
	r.probingMu.Unlock()

	// Send probe queries
	for i := 0; i < 3 && !stopped; i++ {
		if svc == nil {
			r.sendQuery(hostname, protocol.TypeANY)
		} else if owner, err := svc.instanceName(); err == nil {
			r.sendQuestion(&protocol.Question{Name: owner, QType: protocol.TypeANY, QClass: protocol.ClassIN})
		}
		t := time.NewTimer(ProbeInterval)
		select {
		case <-t.C:
		case <-stopCh:
			stopped = true
		}
		t.Stop()
	}

	r.probingMu.Lock()
	conflict = r.probing[key]
	delete(r.probing, key)
	r.probingMu.Unlock()
	return conflict, stopped
}

// markRegisteredPending marks every current registration as awaiting its
// startup probe and returns snapshots of them.
func (r *Responder) markRegisteredPending() (map[string]net.IP, map[string]*Service) {
	hosts := make(map[string]net.IP)
	svcs := make(map[string]*Service)
	r.hostnamesMu.RLock()
	for k, v := range r.hostnames {
		hosts[k] = v
	}
	r.hostnamesMu.RUnlock()
	r.servicesMu.RLock()
	for k, v := range r.services {
		svcs[k] = v
	}
	r.servicesMu.RUnlock()

	r.probingMu.Lock()
	r.pendingHosts = make(map[string]bool, len(hosts))
	for k := range hosts {
		r.pendingHosts[k] = true
	}
	r.pendingServices = make(map[string]bool, len(svcs))
	for k := range svcs {
		r.pendingServices[k] = true
	}
	r.probingMu.Unlock()
	return hosts, svcs
}

// isPending reports whether the hostname (or, with service, the service)
// registered under key awaits its startup probe.
func (r *Responder) isPending(service bool, key string) bool {
	r.probingMu.Lock()
	defer r.probingMu.Unlock()
	if service {
		return r.pendingServices[key]
	}
	return r.pendingHosts[key]
}

// claimRegistered probes the names registered before Start, drops any that
// another host defends, and announces the rest twice, one second apart
// (RFC 6762 §8). It runs wg-tracked and never takes lifecycleMu, which Stop
// holds while it waits for this goroutine.
func (r *Responder) claimRegistered(stopCh <-chan struct{}, hosts map[string]net.IP, svcs map[string]*Service) {
	defer r.wg.Done()
	hostKept := func(name string, ip net.IP) bool {
		r.hostnamesMu.RLock()
		defer r.hostnamesMu.RUnlock()
		cur, ok := r.hostnames[name]
		return ok && cur.Equal(ip)
	}
	svcKept := func(key string, svc *Service) bool {
		r.servicesMu.RLock()
		defer r.servicesMu.RUnlock()
		return r.services[key] == svc
	}
	claimedHosts := make(map[string]net.IP)
	claimedSvcs := make(map[string]*Service)

	for name, ip := range hosts {
		conflict, stopped := r.reprobe(name, stopCh, nil)
		if conflict {
			r.hostnamesMu.Lock()
			if cur, ok := r.hostnames[name]; ok && cur.Equal(ip) {
				delete(r.hostnames, name)
			}
			r.hostnamesMu.Unlock()
			if r.logger != nil {
				r.logger.Warnf("mDNS: %s is already in use on the link; dropped", name)
			}
		}
		if stopped {
			return
		}
		r.probingMu.Lock()
		delete(r.pendingHosts, name)
		r.probingMu.Unlock()
		if !conflict && hostKept(name, ip) {
			r.announceHostname(name, ip)
			claimedHosts[name] = ip
		}
	}
	for key, svc := range svcs {
		conflict, stopped := r.reprobe(svc.FullServiceName(), stopCh, svc)
		if conflict {
			r.servicesMu.Lock()
			if r.services[key] == svc {
				delete(r.services, key)
			}
			r.servicesMu.Unlock()
			if r.logger != nil {
				r.logger.Warnf("mDNS: %s is already in use on the link; dropped", key)
			}
		}
		if stopped {
			return
		}
		r.probingMu.Lock()
		delete(r.pendingServices, key)
		r.probingMu.Unlock()
		if !conflict && svcKept(key, svc) {
			r.announceService(svc)
			claimedSvcs[key] = svc
		}
	}
	if len(claimedHosts)+len(claimedSvcs) == 0 {
		return
	}

	// The second announcement, one second later (RFC 6762 §8.3).
	t := time.NewTimer(AnnounceDelay)
	defer t.Stop()
	select {
	case <-stopCh:
		return
	case <-t.C:
	}
	for name, ip := range claimedHosts {
		if hostKept(name, ip) {
			r.announceHostname(name, ip)
		}
	}
	for key, svc := range claimedSvcs {
		if svcKept(key, svc) {
			r.announceService(svc)
		}
	}
}

// noteProbeConflicts marks every name being probed that a record in the
// Answer section of the response data names (RFC 6762 §8.1).
func (r *Responder) noteProbeConflicts(data []byte) {
	r.probingMu.Lock()
	active := len(r.probing) > 0
	r.probingMu.Unlock()
	if !active {
		return
	}
	msg, err := protocol.UnpackMessage(data)
	if err != nil {
		return
	}
	defer msg.Release()
	r.probingMu.Lock()
	defer r.probingMu.Unlock()
	for _, rr := range msg.Answers {
		if rr == nil || rr.Name == nil {
			continue
		}
		name := dnsKey(rr.Name.EscapedString())
		if _, ok := r.probing[name]; ok {
			r.probing[name] = true
		}
	}
}

// maintenanceLoop handles periodic maintenance tasks.
func (r *Responder) maintenanceLoop(stopCh <-chan struct{}) {
	defer r.wg.Done()

	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			// No re-announcement here: RFC 6762 §8.3 forbids regular
			// periodic announcements; peers re-query before the TTL ends.
			r.cache.Expire()
		}
	}
}

// announceAgain runs send once AnnounceDelay from now, the second of the
// two announcements RFC 6762 §8.3 requires, unless the responder stops
// first. send must re-check that the record is still registered unchanged.
// The goroutine is wg-tracked so Stop orders it before clearing r.conn.
func (r *Responder) announceAgain(send func()) {
	r.lifecycleMu.Lock()
	if !r.running {
		r.lifecycleMu.Unlock()
		return
	}
	stopCh := r.stopCh
	r.wg.Add(1)
	r.lifecycleMu.Unlock()
	go func() {
		defer r.wg.Done()
		t := time.NewTimer(AnnounceDelay)
		defer t.Stop()
		select {
		case <-stopCh:
		case <-t.C:
			send()
		}
	}()
}

// Cache implements a cache for discovered mDNS services.
type Cache struct {
	entries map[string]*cacheEntry
	mu      sync.RWMutex
}

type cacheEntry struct {
	service   *Service
	expiresAt time.Time
}

func mdnsCacheExpiredAt(now, expiresAt time.Time) bool {
	return !now.Before(expiresAt)
}

// NewCache creates a new service cache.
func NewCache() *Cache {
	return &Cache{
		entries: make(map[string]*cacheEntry),
	}
}

// Add adds a service to the cache.
func (c *Cache) Add(svc *Service) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.entries[dnsKey(svc.FullServiceName())] = &cacheEntry{
		service:   cloneService(svc),
		expiresAt: time.Now().Add(time.Duration(svc.TTL) * time.Second),
	}
}

// Get retrieves a service from the cache.
func (c *Cache) Get(fullName string) *Service {
	return c.getAt(fullName, time.Now())
}

func (c *Cache) getAt(fullName string, now time.Time) *Service {
	c.mu.RLock()
	defer c.mu.RUnlock()

	entry, ok := c.entries[dnsKey(fullName)]
	if !ok || mdnsCacheExpiredAt(now, entry.expiresAt) {
		return nil
	}
	return cloneService(entry.service)
}

// GetServices returns all cached services of a given type.
func (c *Cache) GetServices(serviceType string) []*Service {
	return c.getServicesAt(serviceType, time.Now())
}

func (c *Cache) getServicesAt(serviceType string, now time.Time) []*Service {
	c.mu.RLock()
	defer c.mu.RUnlock()

	var result []*Service
	for _, entry := range c.entries {
		if dnsKey(entry.service.ServiceType) == dnsKey(serviceType) && !mdnsCacheExpiredAt(now, entry.expiresAt) {
			result = append(result, cloneService(entry.service))
		}
	}
	return result
}

// Expire removes expired entries from the cache.
func (c *Cache) Expire() {
	c.expireAt(time.Now())
}

func (c *Cache) expireAt(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()

	for name, entry := range c.entries {
		if mdnsCacheExpiredAt(now, entry.expiresAt) {
			delete(c.entries, name)
		}
	}
}

// Len returns the number of cached entries.
func (c *Cache) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries)
}
