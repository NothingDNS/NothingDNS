package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nothingdns/nothingdns/internal/config"
	"github.com/nothingdns/nothingdns/internal/dnssec"
	"github.com/nothingdns/nothingdns/internal/filter"
	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/util"
	"github.com/nothingdns/nothingdns/internal/zone"
)

const onlineSigningOrigin = "signed.test."

func onlineSigningZone(t *testing.T, extra string) *zone.Zone {
	t.Helper()
	return loadTestZoneFile(t, onlineSigningOrigin, "$ORIGIN "+onlineSigningOrigin+`
$TTL 300
@ SOA ns1 h 1 3600 600 604800 300
@ NS ns1
ns1 A 192.0.2.53
www A 192.0.2.1
*.wild TXT "w"
`+extra)
}

// onlineSigningPresigned signs the zone offline with keys of its own.
func onlineSigningPresigned(t *testing.T) (string, *dnssec.Signer) {
	t.Helper()
	signer := dnssecRegSigner(t, onlineSigningOrigin)
	var rrs []*protocol.ResourceRecord
	for _, recs := range onlineSigningZone(t, "").Records {
		for _, rec := range recs {
			rrs = append(rrs, zoneRecordRR(rec))
		}
	}
	signed, err := signer.SignZone(rrs)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, rr := range signed {
		fmt.Fprintf(&b, "%s %d IN %s %s\n", rr.Name.String(), rr.TTL, typeToString(rr.Type), rr.Data.String())
	}
	return b.String(), signer
}

func onlineSigningServe(h *integratedHandler, z *zone.Zone) {
	h.zoneManager.LoadZone(z, "")
	h.RebuildZoneTree()
}

// onlineSigningValidate validates answers of h against ksk as trust anchor.
func onlineSigningValidate(t *testing.T, label string, h *integratedHandler, ksk *dnssec.SigningKey) {
	t.Helper()
	store := dnssec.NewTrustAnchorStore()
	store.AddAnchor(&dnssec.TrustAnchor{Zone: onlineSigningOrigin, KeyTag: ksk.KeyTag, Algorithm: ksk.DNSKEY.Algorithm, PublicKey: ksk.DNSKEY.PublicKey})
	v := dnssec.NewValidator(dnssec.DefaultValidatorConfig(), store, &presignedTestResolver{t: t, h: h})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, q := range []struct {
		name  string
		qtype uint16
	}{
		{"www." + onlineSigningOrigin, protocol.TypeA},
		{onlineSigningOrigin, protocol.TypeDNSKEY},
		{"x.wild." + onlineSigningOrigin, protocol.TypeTXT},
		{"nx." + onlineSigningOrigin, protocol.TypeA},
		{"www." + onlineSigningOrigin, protocol.TypeAAAA},
	} {
		m := dnssecRegAsk(t, h, q.name, q.qtype)
		if res, err := v.ValidateResponse(ctx, m, q.name); res != dnssec.ValidationSecure {
			t.Errorf("%s: %s %s\n EXPECTED SECURE\n ACTUAL   %v (%v)", label, q.name, typeToString(q.qtype), res, err)
		}
	}
}

// A zone that carries its own signatures is served with them although
// dnssec.signing is on for the others. It was signed again with the server's
// keys, which its DNSKEY RRset does not name (F970).
func TestPresignedZoneWithSigningOn(t *testing.T) {
	text, signer := onlineSigningPresigned(t)
	ksk := signer.GetKSKs()[0]
	parse := func() *zone.Zone { return loadTestZoneFile(t, onlineSigningOrigin, text) }

	h := signerSyncHandler(t)
	h.config.DNSSEC.Signing.Enabled = false
	onlineSigningServe(h, parse())
	onlineSigningValidate(t, "signing off (control)", h, ksk)

	h = signerSyncHandler(t)
	onlineSigningServe(h, parse())
	onlineSigningValidate(t, "signing on", h, ksk)
	if signerSyncSigner(h, onlineSigningOrigin) != nil {
		t.Error("the API lists the server's keys for a zone they do not sign")
	}

	// Its transfer goes out as stored.
	var rrs []*protocol.ResourceRecord
	for _, rec := range parse().Lookup(onlineSigningOrigin, "ANY") {
		rrs = append(rrs, zoneRecordRR(rec))
	}
	slices.SortStableFunc(rrs, func(a, b *protocol.ResourceRecord) int { // SOA first
		return map[bool]int{true: 0, false: 1}[a.Type == protocol.TypeSOA] - map[bool]int{true: 0, false: 1}[b.Type == protocol.TypeSOA]
	})
	rrs = append(rrs, rrs[0])
	if got := h.signTransferRecords(onlineSigningOrigin, rrs); len(got) != len(rrs) {
		t.Errorf("transfer of %d records sent as %d", len(rrs), len(got))
	}

	// A reload replaces an unsigned zone by a signed one, and back.
	h = signerSyncHandler(t)
	onlineSigningServe(h, onlineSigningZone(t, ""))
	server := signerSyncSigner(h, onlineSigningOrigin).GetKSKs()[0]
	onlineSigningValidate(t, "unsigned zone (control)", h, server)
	onlineSigningServe(h, parse())
	onlineSigningValidate(t, "after a reload with a signed zone", h, ksk)
	onlineSigningServe(h, onlineSigningZone(t, ""))
	onlineSigningValidate(t, "after a reload with an unsigned zone", h, server)

	// A view holds the signed zone and the global zone of that name is unsigned,
	// or the other way round. Each is served as it is.
	for _, signedInView := range []bool{true, false} {
		h = signerSyncHandler(t)
		inView, global := parse(), onlineSigningZone(t, "")
		if !signedInView {
			inView, global = global, inView
		}
		sh, err := filter.NewSplitHorizon([]filter.ViewConfig{{Name: "in", MatchClients: []string{"192.0.2.0/24"}}})
		if err != nil {
			t.Fatal(err)
		}
		h.viewZones = map[string]map[string]*zone.Zone{"in": {onlineSigningOrigin: inView}}
		h.setSignedViewZones(h.viewZones)
		onlineSigningServe(h, global)
		want := map[bool]*dnssec.SigningKey{true: ksk}
		if s := signerSyncSigner(h, onlineSigningOrigin); s != nil {
			want[false] = s.GetKSKs()[0]
		} else {
			t.Fatal("no signer for the unsigned zone")
		}
		onlineSigningValidate(t, fmt.Sprintf("global zone, signed in view=%v", signedInView), h, want[!signedInView])
		h.splitHorizon = sh // the test client is in the view
		onlineSigningValidate(t, fmt.Sprintf("view zone, signed in view=%v", signedInView), h, want[signedInView])
	}
}

// At start the signers come from NewZoneManager (F970).
func TestPresignedZoneGetsNoSignerAtStart(t *testing.T) {
	text, _ := onlineSigningPresigned(t)
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Storage.DataDir = dir
	cfg.DNSSEC.Signing = config.SigningConfig{Enabled: true, Keys: []config.KeyConfig{
		{PrivateKey: signingTestKeyFile(t, dir, "ksk.pem"), Algorithm: protocol.AlgorithmECDSAP256SHA256, Type: "ksk"},
		{PrivateKey: signingTestKeyFile(t, dir, "zsk.pem"), Algorithm: protocol.AlgorithmECDSAP256SHA256, Type: "zsk"},
	}}
	for name, body := range map[string]string{
		"signed.zone": text,
		"plain.zone":  "$ORIGIN plain.test.\n$TTL 300\n@ SOA ns1 h 1 3600 600 604800 300\n@ NS ns1\nns1 A 192.0.2.53\n",
	} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg.Zones = append(cfg.Zones, p)
	}
	mgr, err := NewZoneManager(cfg, util.NewLogger(util.ERROR, util.TextFormat, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.result.KVStore.Close()
	if mgr.Signers()["plain.test."] == nil {
		t.Error("control: no signer for the unsigned zone")
	}
	if mgr.Signers()[onlineSigningOrigin] != nil {
		t.Error("signer built for a zone that carries its own signatures")
	}
}

// Answers are signed with the keys SignZone uses: the DNSKEY RRset with every
// KSK, other data with every ZSK or, without one, with the KSK. One key taken
// from a map signed each RRset (F969).
func TestOnlineSigningKeys(t *testing.T) {
	const p256, edwards = protocol.AlgorithmECDSAP256SHA256, protocol.AlgorithmED25519
	key := func(alg uint8, typ string) config.KeyConfig {
		file := filepath.Join(t.TempDir(), "k.pem")
		if alg == edwards {
			_, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			der, err := x509.MarshalPKCS8PrivateKey(priv)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
				t.Fatal(err)
			}
		} else {
			file = signingTestKeyFile(t, filepath.Dir(file), "k.pem")
		}
		return config.KeyConfig{PrivateKey: file, Algorithm: alg, Type: typ}
	}
	for _, c := range []struct {
		name string
		keys []config.KeyConfig
	}{
		{"KSK and ZSK (control)", []config.KeyConfig{key(p256, "ksk"), key(p256, "zsk")}},
		{"KSK rollover", []config.KeyConfig{key(p256, "ksk"), key(p256, "ksk"), key(p256, "zsk")}},
		{"ZSK rollover", []config.KeyConfig{key(p256, "ksk"), key(p256, "zsk"), key(p256, "zsk")}},
		{"algorithm rollover", []config.KeyConfig{key(p256, "ksk"), key(p256, "zsk"), key(edwards, "ksk"), key(edwards, "zsk")}},
		{"single key", []config.KeyConfig{key(p256, "ksk")}},
		{"ZSK only", []config.KeyConfig{key(p256, "zsk")}}, // F973
		{"type omitted", []config.KeyConfig{key(p256, "")}},
	} {
		h := signerSyncHandler(t)
		h.config.DNSSEC.Signing.Keys = c.keys
		onlineSigningServe(h, onlineSigningZone(t, ""))
		signer := signerSyncSigner(h, onlineSigningOrigin)
		var ksks, zsks []uint16
		for _, k := range signer.GetKSKs() {
			ksks = append(ksks, k.KeyTag)
		}
		for _, k := range signer.GetZSKs() {
			zsks = append(zsks, k.KeyTag)
		}
		if len(zsks) == 0 {
			zsks = ksks
		}
		if len(ksks) == 0 {
			ksks = zsks
		}
		slices.Sort(ksks)
		slices.Sort(zsks)
		for _, q := range []struct {
			name    string
			qtype   uint16
			covered uint16
			want    []uint16
		}{
			{onlineSigningOrigin, protocol.TypeDNSKEY, protocol.TypeDNSKEY, ksks},
			{"www." + onlineSigningOrigin, protocol.TypeA, protocol.TypeA, zsks},
			{"x.wild." + onlineSigningOrigin, protocol.TypeTXT, protocol.TypeTXT, zsks},
			{"nx." + onlineSigningOrigin, protocol.TypeA, protocol.TypeSOA, zsks},
		} {
			m := dnssecRegAsk(t, h, q.name, q.qtype)
			var got []uint16
			for _, rr := range append(slices.Clone(m.Answers), m.Authorities...) {
				if sig, ok := rr.Data.(*protocol.RDataRRSIG); ok && sig.TypeCovered == q.covered {
					got = append(got, sig.KeyTag)
				}
			}
			slices.Sort(got)
			if !slices.Equal(got, q.want) {
				t.Errorf("%s: %s %s, keys that signed %s\n EXPECTED %v\n ACTUAL   %v", c.name, q.name, typeToString(q.qtype), typeToString(q.covered), q.want, got)
			}
		}
		if t.Failed() {
			continue
		}
		for _, ksk := range signer.GetKeys() { // whichever the parent's DS names
			if !slices.Contains(ksks, ksk.KeyTag) {
				continue
			}
			onlineSigningValidate(t, c.name, h, ksk)
		}
	}
}

// The key tag is a checksum over the key, and 0 is a tag like any other (RFC
// 4034 appendix B). About one key in 65,536 has it; such a key was refused and
// its zone served unsigned (F1026).
func TestOnlineSigningWithKeyTagZero(t *testing.T) {
	for _, c := range []struct {
		name string
		seed uint32
		zero bool
	}{{"another tag (control)", 1, false}, {"tag 0", 31817, true}} {
		seed := make([]byte, ed25519.SeedSize)
		binary.BigEndian.PutUint32(seed, c.seed)
		der, err := x509.MarshalPKCS8PrivateKey(ed25519.NewKeyFromSeed(seed))
		if err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(t.TempDir(), "k.pem")
		if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		h := signerSyncHandler(t)
		h.config.DNSSEC.Signing.Keys = []config.KeyConfig{{PrivateKey: file, Algorithm: protocol.AlgorithmED25519, Type: "ksk"}}
		onlineSigningServe(h, onlineSigningZone(t, ""))
		signer := signerSyncSigner(h, onlineSigningOrigin)
		if signer == nil {
			t.Fatalf("%s: the zone is served unsigned", c.name)
		}
		key := signer.GetKSKs()[0]
		if (key.KeyTag == 0) != c.zero {
			t.Fatalf("%s: setup: key tag %d", c.name, key.KeyTag)
		}
		onlineSigningValidate(t, c.name, h, key)
	}
}

// DNSKEY records in the zone file are published with the configured keys and
// signed by the KSK (F971).
func TestOnlineSigningWithDNSKEYInZoneFile(t *testing.T) {
	h := signerSyncHandler(t)
	onlineSigningServe(h, onlineSigningZone(t, ""))
	own := signerSyncSigner(h, onlineSigningOrigin)
	onlineSigningValidate(t, "none in the file (control)", h, own.GetKSKs()[0])

	records := func(keys map[uint16]*dnssec.SigningKey) (text string) {
		for _, k := range keys {
			text += "@ 120 DNSKEY " + k.DNSKEY.String() + "\n"
		}
		return text
	}
	all := func(s *dnssec.Signer) map[uint16]*dnssec.SigningKey {
		m := make(map[uint16]*dnssec.SigningKey)
		for _, k := range append(s.GetKSKs(), s.GetZSKs()...) {
			m[k.KeyTag] = k
		}
		return m
	}
	other := dnssecRegSigner(t, onlineSigningOrigin)
	for _, c := range []struct {
		name string
		file string
		want int
	}{
		{"the configured keys", records(all(own)), 2},
		{"other keys (another provider's)", records(all(other)), 4},
	} {
		onlineSigningServe(h, onlineSigningZone(t, c.file))
		onlineSigningValidate(t, c.name, h, own.GetKSKs()[0])
		m := dnssecRegAsk(t, h, onlineSigningOrigin, protocol.TypeDNSKEY)
		if n := dnssecRegCount(m.Answers, protocol.TypeDNSKEY); n != c.want {
			t.Errorf("%s: %d DNSKEY records, want %d", c.name, n, c.want)
		}
		for _, rr := range m.Answers {
			if rr.TTL != 120 {
				t.Errorf("%s: %s TTL %d, want the file's 120", c.name, typeToString(rr.Type), rr.TTL)
			}
		}
	}

	// Without a signer the file's records are the answer.
	h.config.DNSSEC.Signing.Enabled = false
	h.zoneSigners = nil
	m := dnssecRegAsk(t, h, onlineSigningOrigin, protocol.TypeDNSKEY)
	if n := dnssecRegCount(m.Answers, protocol.TypeDNSKEY); n != 2 || len(m.Answers) != 2 {
		t.Errorf("no signer (control): %v", m.Answers)
	}
}

// The signers are brought up to date from the zone mutation hook, which now
// reads the zones. Changes and signed answers must not wait for each other.
func TestZoneChangesWithSigningOn(t *testing.T) {
	h := signerSyncHandler(t)
	h.zoneManager.SetMutationHook(func(string, bool) { h.RebuildZoneTree() })
	onlineSigningServe(h, onlineSigningZone(t, ""))
	done := make(chan error, 3)
	go func() {
		for i := range 50 {
			rec := zone.Record{Name: fmt.Sprintf("a%d.%s", i, onlineSigningOrigin), Type: "A", TTL: 300, RData: "192.0.2.9"}
			if err := h.zoneManager.AddRecord(onlineSigningOrigin, rec); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	go func() {
		for range 50 { // as after a dynamic update
			z, _ := h.zoneManager.Get(onlineSigningOrigin)
			z.Lock()
			z.DefaultTTL++
			z.Unlock()
			h.zoneManager.NotifyMutated(onlineSigningOrigin)
		}
		done <- nil
	}()
	go func() {
		for range 50 {
			q, _ := protocol.NewQuery(1, "www."+onlineSigningOrigin, protocol.TypeA)
			q.SetEDNS0(4096, true)
			w := newCaptureWriter("192.0.2.100", "udp")
			h.ServeDNS(w, q)
			if w.msg == nil || !dnssecRegSigCovers(w.msg.Answers, protocol.TypeA) {
				done <- fmt.Errorf("unsigned answer: %v", w.msg)
				return
			}
		}
		done <- nil
	}()
	for range 3 {
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(30 * time.Second):
			t.Fatal("zone changes and answers block each other")
		}
	}
	onlineSigningValidate(t, "after the changes", h, signerSyncSigner(h, onlineSigningOrigin).GetKSKs()[0])
}

// dnssec.signing.signature_validity sets how long signatures made at query time
// are valid too, not only transferred ones (F975).
func TestOnlineSignatureValidity(t *testing.T) {
	for setting, want := range map[string]time.Duration{"": 30 * 24 * time.Hour, "168h": 168 * time.Hour, "2m": 2 * time.Minute} {
		h := signerSyncHandler(t)
		h.config.DNSSEC.Signing.SignatureValidity = setting
		onlineSigningServe(h, onlineSigningZone(t, ""))
		for _, q := range []struct {
			name  string
			qtype uint16
		}{{"www." + onlineSigningOrigin, protocol.TypeA}, {"nx." + onlineSigningOrigin, protocol.TypeA}, {onlineSigningOrigin, protocol.TypeDNSKEY}} {
			m := dnssecRegAsk(t, h, q.name, q.qtype)
			n := 0
			for _, rr := range append(slices.Clone(m.Answers), m.Authorities...) {
				if sig, ok := rr.Data.(*protocol.RDataRRSIG); ok {
					n++
					if got := time.Until(time.Unix(int64(sig.Expiration), 0)); got > want || got < want-time.Minute {
						t.Errorf("signature_validity %q: %s %s signature valid for\n EXPECTED %v\n ACTUAL   %v", setting, q.name, typeToString(q.qtype), want, got.Round(time.Second))
					}
				}
			}
			if n == 0 {
				t.Errorf("%s: no signature", q.name)
			}
		}
	}
}

// A cached answer is dropped before its signatures expire (F975).
func TestCachedAnswerDoesNotOutliveSignature(t *testing.T) {
	for validity, wantMax := range map[time.Duration]uint32{24 * time.Hour: 300, 2 * time.Minute: 60} {
		h := signerSyncHandler(t)
		z := onlineSigningZone(t, "")
		name, err := protocol.ParseName("www." + onlineSigningOrigin)
		if err != nil {
			t.Fatal(err)
		}
		key := authoritativeCachePrefix(z) + "k"
		h.cacheAuthoritative(z, key, &protocol.Message{Answers: []*protocol.ResourceRecord{
			{Name: name, Type: protocol.TypeA, Class: protocol.ClassIN, TTL: 300, Data: &protocol.RDataA{}},
			{Name: name, Type: protocol.TypeRRSIG, Class: protocol.ClassIN, TTL: 300, Data: &protocol.RDataRRSIG{
				TypeCovered: protocol.TypeA, SignerName: name, Expiration: uint32(time.Now().Add(validity).Unix())}},
		}})
		e := h.cache.Get(key)
		if e == nil {
			t.Fatalf("validity %v: answer not cached", validity)
		}
		if left := time.Until(e.ExpireTime); left > time.Duration(wantMax)*time.Second+time.Second || left < 30*time.Second {
			t.Errorf("validity %v: cached for %v, want at most %d s", validity, left.Round(time.Second), wantMax)
		}
	}
}
