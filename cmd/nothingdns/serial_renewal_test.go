package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nothingdns/nothingdns/internal/config"
	"github.com/nothingdns/nothingdns/internal/util"
	"github.com/nothingdns/nothingdns/internal/zone"
)

// A secondary gets new signatures only when the serial changes (F1023).
func TestSerialRenewal(t *testing.T) {
	dir := t.TempDir()
	zones := zone.NewManager()
	add := func(name string) {
		z := zone.NewZone(name)
		z.SOA = &zone.SOARecord{MName: "ns." + name, RName: "h." + name, Serial: 5, Refresh: 3600, Retry: 600, Expire: 86400, Minimum: 60, TTL: 60}
		zones.LoadZone(z, "")
	}
	serial := func(name string) uint32 {
		t.Helper()
		soa, err := zones.SOA(name)
		if err != nil {
			t.Fatal(err)
		}
		if soa.Refresh != 3600 {
			t.Errorf("%s: refresh changed to %d", name, soa.Refresh)
		}
		return soa.Serial
	}
	add("signed.example.")
	add("plain.example.") // control: not signed
	signed := []string{"signed.example.", "view-only.example."}
	cfg := config.DefaultConfig()
	cfg.Storage.DataDir = dir
	cfg.DNSSEC.Signing = config.SigningConfig{Enabled: true, SignatureValidity: "48h", RenewSerial: true}
	start := func() *serialRenewer {
		r := newSerialRenewer(cfg, &integratedHandler{}, zones, nil, util.NewLogger(util.ERROR, util.TextFormat, nil))
		r.signed = func() []string { return signed }
		return r
	}

	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	step := func(what string, r *serialRenewer, after time.Duration, name string, raised bool) {
		t.Helper()
		before := serial(name)
		now = now.Add(after)
		r.check(now)
		if got := serial(name) != before; got != raised {
			t.Errorf("%s: EXPECTED raised=%v ACTUAL %v", what, raised, got)
		}
	}
	r := start()
	step("first run, age unknown", r, 0, "signed.example.", true)
	step("half the validity not reached", r, 23*time.Hour, "signed.example.", false)
	r = start()
	step("just restarted", r, 0, "signed.example.", false)
	step("due, counted across the restart", r, time.Hour, "signed.example.", true)
	if _, err := zones.UpdateSOA("signed.example.", zone.SOAUpdate{Refresh: new(uint32(3600))}); err != nil {
		t.Fatal(err)
	}
	step("changed by the operator", r, 23*time.Hour, "signed.example.", false)
	step("counted from that change", r, 23*time.Hour, "signed.example.", false)
	add("new.example.")
	signed = append(signed, "new.example.")
	step("new zone", r, 0, "new.example.", false)
	step("new zone, due", r, 24*time.Hour, "new.example.", true)
	step("clock set back", r, -1000*time.Hour, "new.example.", false)
	step("due by the new clock", r, 24*time.Hour, "new.example.", true)
	if serial("plain.example.") != 5 {
		t.Error("unsigned zone: serial changed")
	}
	if _, err := os.Stat(filepath.Join(dir, serialStateFile)); err != nil {
		t.Error(err)
	}
}

func TestSerialRenewalOff(t *testing.T) {
	for _, c := range []struct {
		name    string
		allow   []string
		signing bool
		warns   bool
	}{
		{"signed, transferable", []string{"192.0.2.1"}, true, true},
		{"signed, no transfers", nil, true, false},
		{"not signed", []string{"192.0.2.1"}, false, false},
	} {
		cfg := config.DefaultConfig()
		cfg.Transfer.AllowList = c.allow
		cfg.DNSSEC.Signing.Enabled = c.signing
		var out strings.Builder
		r := newSerialRenewer(cfg, nil, nil, nil, util.NewLogger(util.WARN, util.TextFormat, &out))
		if r != nil || strings.Contains(out.String(), "renew_serial") != c.warns {
			t.Errorf("%s: EXPECTED off, warning=%v ACTUAL %v %q", c.name, c.warns, r, out.String())
		}
		r.run(nil) // nil is a renewer that does nothing
	}
}
