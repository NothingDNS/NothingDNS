package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nothingdns/nothingdns/internal/config"
	"github.com/nothingdns/nothingdns/internal/filter"
	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/transfer"
	"github.com/nothingdns/nothingdns/internal/util"
	"github.com/nothingdns/nothingdns/internal/zone"
)

// dnssec.signing signs every zone the server is authoritative for. A zone
// configured only in a view was served unsigned and without a DNSKEY, which
// validators reject while the parent publishes a DS (F967).
func TestViewOnlyZoneIsSigned(t *testing.T) {
	h := signerSyncHandler(t)
	signerSyncCreate(t, h, "global.test.")
	h.RebuildZoneTree()

	load := func(origin string) (*zone.Zone, error) {
		return zone.ParseFile(origin, strings.NewReader("$ORIGIN "+origin+"\n$TTL 300\n@ SOA ns1 h 1 3600 600 604800 300\n@ NS ns1\nns1 A 192.0.2.53\n"))
	}
	view := func(zones ...string) {
		t.Helper()
		if err := h.ReloadViews([]filter.ViewConfig{{Name: "all", MatchClients: []string{"any"}, ZoneFiles: zones}}, load); err != nil {
			t.Fatal(err)
		}
	}
	signatures := func(origin string, qtype uint16) (n int) {
		t.Helper()
		m := newTestQuery(t, origin, qtype)
		m.SetEDNS0(1232, true)
		w := newCaptureWriter("192.0.2.100", "tcp")
		h.ServeDNS(w, m)
		if w.msg == nil {
			t.Fatalf("%s: no response", origin)
		}
		for _, rr := range w.msg.Answers {
			if rr.Type == protocol.TypeRRSIG {
				n++
			}
		}
		return n
	}
	check := func(step, origin string, want bool) {
		t.Helper()
		for _, qtype := range []uint16{protocol.TypeSOA, protocol.TypeDNSKEY} {
			if n := signatures(origin, qtype); (n > 0) != want {
				t.Errorf("%s: %s %s\n EXPECTED signed=%v\n ACTUAL   %d signatures", step, origin, protocol.TypeString(qtype), want, n)
			}
		}
	}

	view("global.test.", "viewonly.test.")
	check("view loaded", "global.test.", true) // control
	check("view loaded", "viewonly.test.", true)

	h.RebuildZoneTree() // a zone change elsewhere keeps the signer
	check("after a zone change", "viewonly.test.", true)

	// A denial is signed too.
	m := newTestQuery(t, "nope.viewonly.test.", protocol.TypeA)
	m.SetEDNS0(1232, true)
	w := newCaptureWriter("192.0.2.100", "tcp")
	h.ServeDNS(w, m)
	types := map[uint16]int{}
	for _, rr := range w.msg.Authorities {
		types[rr.Type]++
	}
	if w.msg.Header.Flags.RCODE != protocol.RcodeNameError || types[protocol.TypeNSEC] == 0 || types[protocol.TypeRRSIG] <= types[protocol.TypeNSEC] {
		t.Errorf("denial: rcode %d, authority types %v; want NXDOMAIN with signed SOA and NSEC", w.msg.Header.Flags.RCODE, types)
	}

	view("global.test.")
	if signerSyncSigner(h, "viewonly.test.") != nil {
		t.Error("signer kept for a zone no view has any more")
	}
	check("view zone removed", "global.test.", true) // control
}

// At start the views are set on the handler directly, not through a reload.
// Origins that must not be signed here get no signer: signers are kept by
// origin, so one would also sign the other zone of that name.
func TestViewZoneSignersAtStart(t *testing.T) {
	h := signerSyncHandler(t)
	sm := transfer.NewSlaveManager(nil)
	defer sm.Stop()
	if err := sm.AddSlaveZone(transfer.SlaveZoneConfig{ZoneName: "secondary.test.", Masters: []string{"127.0.0.1:1"}}); err != nil {
		t.Fatal(err)
	}
	h.transfer.SlaveManager = sm

	presigned := zone.NewZone("presigned.test.")
	presigned.Records["presigned.test."] = []zone.Record{
		{Name: "presigned.test.", Type: "SOA", TTL: 300, RData: "ns1.presigned.test. h.presigned.test. 1 3600 600 604800 300"},
		{Name: "presigned.test.", Type: "RRSIG", TTL: 300, RData: "SOA 13 2 300 20370101000000 20260101000000 1 presigned.test. AAAA"},
		{Name: "presigned.test.", Type: "NSEC", TTL: 300, RData: "presigned.test. SOA RRSIG NSEC"},
	}
	h.viewZones = map[string]map[string]*zone.Zone{
		"a": {"viewonly.test.": zone.NewZone("viewonly.test."), "secondary.test.": zone.NewZone("secondary.test."), "presigned.test.": presigned},
		"b": {"presigned.test.": zone.NewZone("presigned.test.")},
	}
	h.setSignedViewZones(h.viewZones)
	h.RebuildZoneTree()
	for origin, want := range map[string]bool{"viewonly.test.": true, "secondary.test.": false, "presigned.test.": false} {
		if got := signerSyncSigner(h, origin) != nil; got != want {
			t.Errorf("%s: signer=%v, want %v", origin, got, want)
		}
	}
}

// -validate-config reports a signing key that cannot be loaded also when all
// zones are in views.
func TestValidateChecksSignerOfViewZones(t *testing.T) {
	dir := t.TempDir()
	zoneFile := filepath.Join(dir, "v.zone")
	if err := os.WriteFile(zoneFile, []byte("$ORIGIN viewonly.test.\n$TTL 300\n@ SOA ns1 h 1 3600 600 604800 300\n@ NS ns1\nns1 A 192.0.2.53\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Storage.DataDir = dir
	cfg.Views = []config.ViewConfig{{Name: "all", MatchClients: []string{"any"}, ZoneFiles: []string{zoneFile}}}
	key := config.KeyConfig{PrivateKey: signingTestKeyFile(t, dir, "zsk.pem"), Algorithm: protocol.AlgorithmECDSAP256SHA256, Type: "zsk"}
	cfg.DNSSEC.Signing = config.SigningConfig{Enabled: true, Keys: []config.KeyConfig{key}}
	if err := validateRuntimeAssets(cfg); err != nil {
		t.Fatalf("valid key (control): %v", err)
	}
	cfg.DNSSEC.Signing.Keys[0].PrivateKey = filepath.Join(dir, "missing.pem")
	var out strings.Builder
	prev := util.GetDefaultLogger()
	util.SetDefaultLogger(util.NewLogger(util.WARN, util.TextFormat, &out))
	defer util.SetDefaultLogger(prev)
	// Reported, but not an error: the server runs then (F1019).
	if err := validateRuntimeAssets(cfg); err != nil || !strings.Contains(out.String(), "viewonly.test. in view all is served UNSIGNED") {
		t.Fatalf("missing key: EXPECTED a warning ACTUAL error %v, log %q", err, out.String())
	}
}
