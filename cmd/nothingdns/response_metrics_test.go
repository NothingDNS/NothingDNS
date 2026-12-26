package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"testing"
	"time"

	"github.com/nothingdns/nothingdns/internal/blocklist"
	"github.com/nothingdns/nothingdns/internal/cache"
	"github.com/nothingdns/nothingdns/internal/config"
	"github.com/nothingdns/nothingdns/internal/dnscookie"
	"github.com/nothingdns/nothingdns/internal/filter"
	"github.com/nothingdns/nothingdns/internal/metrics"
	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/rpz"
	"github.com/nothingdns/nothingdns/internal/transfer"
	"github.com/nothingdns/nothingdns/internal/zone"
)

// startMetricsScrape gives h a collector that serves on loopback and returns a
// function reading one labelled counter from the exporter's output.
func startMetricsScrape(t *testing.T, h *integratedHandler) func(metric, label string) map[string]int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	h.metrics = metrics.New(metrics.Config{Enabled: true, Bind: addr})
	if err := h.metrics.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.metrics.Stop() })

	return func(metric, label string) map[string]int {
		t.Helper()
		resp, err := http.Get("http://" + addr + "/metrics")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]int{}
		re := regexp.MustCompile(`(?m)^` + metric + `\{` + label + `="([^"]*)"\} (\d+)$`)
		for _, m := range re.FindAllStringSubmatch(string(body), -1) {
			n, err := strconv.Atoi(m[2])
			if err != nil {
				t.Fatal(err)
			}
			out[m[1]] = n
		}
		return out
	}
}

// F926: nothingdns_responses_total is "responses sent, by RCODE", but it was
// recorded at some fifty call sites. Refusals and blocked answers were never
// counted, and a cached answer that was then blocked counted as NOERROR.
func TestResponsesTotalCountsWhatWasSent(t *testing.T) {
	const cached = "cached.example.net."
	plain := func(name string) func(t *testing.T) *protocol.Message {
		return func(t *testing.T) *protocol.Message { return newTestQuery(t, name, protocol.TypeA) }
	}
	tests := []struct {
		name   string
		client string
		proto  string
		setup  func(t *testing.T, h *integratedHandler)
		query  func(t *testing.T) *protocol.Message
		want   int // RCODE, -1 for no response
	}{
		{name: "zone answer", query: plain("www.example.com."), want: 0},
		{name: "zone NXDOMAIN", query: plain("nope.example.com."), want: 3},
		{name: "no upstream", query: plain("other.example.net."), want: 2},
		{name: "blocklist", query: plain("ads.example.net."), want: 3},
		{name: "ACL refusal", client: "192.0.2.66", query: plain("www.example.com."), want: 5},
		{name: "RPZ NXDOMAIN", query: plain("rpz.example.net."), want: 3},
		{name: "RPZ drop", query: plain("drop.example.net."), want: -1},
		{
			name: "rate limit",
			setup: func(t *testing.T, h *integratedHandler) {
				h.security.RateLimiter = filter.NewRateLimiter(config.RRLConfig{Enabled: true, Rate: 1, Burst: 1})
				t.Cleanup(h.security.RateLimiter.Stop)
				h.security.RateLimiter.Allow(net.ParseIP("127.0.0.1"))
			},
			query: plain("www.example.com."), want: 5,
		},
		{
			name: "cached answer whose CNAME target is blocked",
			setup: func(t *testing.T, h *integratedHandler) {
				target := ttlName(t, "ads.example.net.")
				h.cache.Set(cache.MakeKey(cached, protocol.TypeA, false), &protocol.Message{
					Header: protocol.Header{Flags: protocol.NewResponseFlags(protocol.RcodeSuccess)},
					Answers: []*protocol.ResourceRecord{
						{Name: ttlName(t, cached), Type: protocol.TypeCNAME, Class: protocol.ClassIN, TTL: 300, Data: &protocol.RDataCNAME{CName: target}},
						{Name: target, Type: protocol.TypeA, Class: protocol.ClassIN, TTL: 300, Data: &protocol.RDataA{Address: [4]byte{192, 0, 2, 80}}},
					},
				}, 300)
			},
			query: plain(cached), want: 3,
		},
		{
			name: "no question",
			query: func(t *testing.T) *protocol.Message {
				return &protocol.Message{Header: protocol.Header{ID: 1}}
			},
			want: 1,
		},
		{
			name: "BADVERS",
			query: func(t *testing.T) *protocol.Message {
				q := newTestQuery(t, "www.example.com.", protocol.TypeA)
				q.SetEDNS0(1232, false)
				q.GetOPT().TTL = protocol.BuildEDNSTTL(0, 1, false, 0)
				return q
			},
			want: 16,
		},
		{
			name: "TSIG-signed query",
			query: func(t *testing.T) *protocol.Message {
				q := newTestQuery(t, "www.example.com.", protocol.TypeA)
				rr, err := transfer.SignMessage(q, tsigQueryKey(), 300)
				if err != nil {
					t.Fatal(err)
				}
				q.Additionals = append(q.Additionals, rr)
				return q
			},
			want: 0,
		},
		{
			name:  "refused AXFR",
			proto: "tcp",
			query: func(t *testing.T) *protocol.Message { return newTestQuery(t, "example.com.", protocol.TypeAXFR) },
			want:  5,
		},
		{
			name:   "AXFR",
			client: "10.0.0.1",
			proto:  "tcp",
			setup: func(t *testing.T, h *integratedHandler) {
				h.transfer.AXFRServer = newDoTTransferTestHandler().transfer.AXFRServer
			},
			query: func(t *testing.T) *protocol.Message { return newTestQuery(t, "example.com.", protocol.TypeAXFR) },
			want:  0,
		},
		{
			name:   "IXFR",
			client: "10.0.0.1",
			proto:  "tcp",
			setup: func(t *testing.T, h *integratedHandler) {
				h.transfer.IXFRServer = newDoTTransferTestHandler().transfer.IXFRServer
			},
			query: func(t *testing.T) *protocol.Message {
				q := newTestQuery(t, "example.com.", protocol.TypeIXFR)
				q.Authorities = []*protocol.ResourceRecord{{
					Name: ttlName(t, "example.com."), Type: protocol.TypeSOA, Class: protocol.ClassIN, TTL: 300,
					Data: &protocol.RDataSOA{Serial: 1, MName: ttlName(t, "ns1.example.com."), RName: ttlName(t, "admin.example.com.")},
				}}
				return q
			},
			want: 0,
		},
		{
			name: "NOTIFY from a server that is no master",
			setup: func(t *testing.T, h *integratedHandler) {
				h.transfer.NotifyHandler = transfer.NewNOTIFYSlaveHandler(h.zones)
			},
			query: func(t *testing.T) *protocol.Message {
				q := newTestQuery(t, "example.com.", protocol.TypeSOA)
				q.Header.Flags.Opcode = protocol.OpcodeNotify
				return q
			},
			want: 5,
		},
		{
			name: "TSIG-signed UPDATE",
			setup: func(t *testing.T, h *integratedHandler) {
				h.zoneManager = zone.NewManager()
				ddns := transfer.NewDynamicDNSHandler(h.zones)
				ddns.SetZonesMu(&h.zonesMu)
				keys := transfer.NewKeyStore()
				keys.AddKey(tsigQueryKey())
				ddns.SetKeyStore(keys)
				ddns.AllowKeyUpdate(tsigQueryKey().Name, "example.com.")
				h.transfer.DDNSHandler = ddns
			},
			query: func(t *testing.T) *protocol.Message {
				q := newTestQuery(t, "example.com.", protocol.TypeSOA)
				q.Header.Flags = protocol.Flags{Opcode: protocol.OpcodeUpdate}
				q.Authorities = []*protocol.ResourceRecord{{
					Name: ttlName(t, "new.example.com."), Type: protocol.TypeA, Class: protocol.ClassIN, TTL: 300,
					Data: &protocol.RDataA{Address: [4]byte{192, 0, 2, 9}},
				}}
				rr, err := transfer.SignMessage(q, tsigQueryKey(), 300)
				if err != nil {
					t.Fatal(err)
				}
				q.Additionals = append(q.Additionals, rr)
				return q
			},
			want: 0,
		},
		{
			name: "BADCOOKIE",
			setup: func(t *testing.T, h *integratedHandler) {
				jar, err := dnscookie.NewCookieJar(time.Hour)
				if err != nil {
					t.Fatal(err)
				}
				h.cookieJar = jar
			},
			query: func(t *testing.T) *protocol.Message {
				q := newTestQuery(t, "www.example.com.", protocol.TypeA)
				q.SetEDNS0(1232, false)
				stale := make([]byte, 16)
				stale[0] = 1
				binary.BigEndian.PutUint32(stale[4:8], uint32(time.Now().Unix()))
				q.GetOPT().Data.(*protocol.RDataOPT).AddOption(protocol.OptionCodeCookie, append([]byte("clientck"), stale...))
				return q
			},
			want: protocol.RcodeBadCookie,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := tsigQueryHandler(t)
			scrape := startMetricsScrape(t, h)
			bl := blocklist.New(blocklist.Config{Enabled: true, CNAMEInspection: true})
			bl.AddDomain("ads.example.net")
			h.security.Blocklist = bl
			h.security.RPZEngine = rpz.NewEngine(rpz.Config{Enabled: true})
			h.security.RPZEngine.AddQNAMERule("rpz.example.net", rpz.ActionNXDOMAIN, "")
			h.security.RPZEngine.AddQNAMERule("drop.example.net", rpz.ActionDrop, "")
			acl, err := filter.NewACLChecker([]config.ACLRule{{Name: "local", Networks: []string{"127.0.0.0/8", "10.0.0.0/8"}, Action: "allow"}}, true)
			if err != nil {
				t.Fatal(err)
			}
			h.security.ACLChecker = acl
			if tt.setup != nil {
				tt.setup(t, h)
			}
			client, proto := tt.client, tt.proto
			if client == "" {
				client = "127.0.0.1"
			}
			if proto == "" {
				proto = "udp"
			}
			w := newCaptureWriter(client, proto)
			h.ServeDNS(w, tt.query(t))

			sent := -1
			if w.msg != nil {
				sent = int(w.msg.Header.Flags.RCODE)
			}
			if tt.want != 16 && sent != tt.want { // BADVERS is split between header and OPT
				t.Fatalf("setup: response RCODE = %d, want %d", sent, tt.want)
			}
			want := map[string]int{}
			if tt.want >= 0 {
				want[strconv.Itoa(tt.want)] = 1
			}
			if got := scrape("nothingdns_responses_total", "rcode"); fmt.Sprint(got) != fmt.Sprint(want) {
				t.Fatalf("responses_total = %v, want %v", got, want)
			}
		})
	}
}

// F925: nothingdns_upstream_queries_total{server} counted every forwarded
// query against the first configured server.
func TestUpstreamQueriesTotalNamesTheServerAsked(t *testing.T) {
	first, second := cnameUpstream(t, "a.example.net."), cnameUpstream(t, "b.example.net.")
	h := newTestHandler()
	scrape := startMetricsScrape(t, h)
	h.config.Upstream.Servers = []string{first, second}
	h.config.Upstream.Strategy = "round_robin"
	h.config.Resolution.Timeout = "2s"
	mgr, err := NewUpstreamManager(h.config, h.logger)
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Stop()
	applyUpstreamComponents(&upstreamReloadPlan{upstreamManager: mgr, dnssecManager: &DNSSECManager{}}, nil, h, nil)

	start := time.Now()
	for i := 0; i < 4; i++ {
		w := newCaptureWriter("127.0.0.1", "udp")
		h.ServeDNS(w, newTestQuery(t, fmt.Sprintf("q%d.example.net.", i), protocol.TypeA))
		if w.msg == nil || w.msg.Header.Flags.RCODE != protocol.RcodeSuccess {
			t.Fatalf("query %d not answered after %v: %+v", i, time.Since(start), w.msg)
		}
	}
	got := scrape("nothingdns_upstream_queries_total", "server")
	if got[first] != 2 || got[second] != 2 || len(got) != 2 {
		t.Fatalf("upstream_queries_total = %v, want 2 for %s and 2 for %s", got, first, second)
	}
}
