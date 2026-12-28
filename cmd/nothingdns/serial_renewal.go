package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/nothingdns/nothingdns/internal/cluster"
	"github.com/nothingdns/nothingdns/internal/config"
	"github.com/nothingdns/nothingdns/internal/dnssec"
	"github.com/nothingdns/nothingdns/internal/util"
	"github.com/nothingdns/nothingdns/internal/zone"
)

// serialRenewer raises the SOA serial of zones the server signs online before
// the signatures its secondaries hold expire (F1023): a transfer carries
// signatures valid for dnssec.signing.signature_validity, and a secondary only
// transfers again when the serial changes. Enabled by
// dnssec.signing.renew_serial.
type serialRenewer struct {
	path    string        // state file
	every   time.Duration // age of a serial at which it is raised
	signed  func() []string
	zones   *zone.Manager
	cluster *cluster.Cluster // nil without a Raft cluster
	logger  *util.Logger

	seen map[string]seenSerial
	// firstRun: there was no state file, so secondaries may hold signatures of
	// any age.
	firstRun bool
}

// seenSerial is a zone's serial and when it was first seen.
type seenSerial struct {
	Serial uint32    `json:"serial"`
	Since  time.Time `json:"since"`
}

const serialStateFile = "zone_serials.json"

// newSerialRenewer returns nil when serials are not to be renewed.
func newSerialRenewer(cfg *config.Config, h *integratedHandler, zones *zone.Manager, c *cluster.Cluster, logger *util.Logger) *serialRenewer {
	signing := cfg.DNSSEC.Signing
	if !signing.Enabled {
		return nil
	}
	validity := dnssec.DefaultSignerConfig().SignatureValidity
	if d, err := time.ParseDuration(signing.SignatureValidity); err == nil && d > 0 {
		validity = d
	}
	if !signing.RenewSerial {
		if len(cfg.Transfer.AllowList) > 0 || len(cfg.Transfer.AlsoNotify) > 0 {
			logger.Warnf("DNSSEC: secondaries hold signatures valid for %s and get new ones only when a zone's serial changes; "+
				"set dnssec.signing.renew_serial: true, or raise the serial of unchanged zones yourself in time", validity)
		}
		return nil
	}
	if c != nil && !c.IsRaftMode() {
		logger.Warnf("DNSSEC: dnssec.signing.renew_serial has no effect with cluster.consensus_mode swim, where every node would raise the serial on its own")
		return nil
	}
	r := &serialRenewer{
		path:    filepath.Join(persistentZoneDBDir(cfg), serialStateFile),
		every:   validity / 2,
		signed:  h.signedZoneNames,
		zones:   zones,
		cluster: c,
		logger:  logger,
		seen:    make(map[string]seenSerial),
	}
	data, err := os.ReadFile(r.path)
	if err == nil {
		err = json.Unmarshal(data, &r.seen)
	}
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			logger.Warnf("DNSSEC: %s cannot be read (%v); raising the serial of every signed zone once", r.path, err)
		}
		r.seen, r.firstRun = make(map[string]seenSerial), true
	}
	return r
}

func (r *serialRenewer) run(stop <-chan struct{}) {
	if r == nil {
		return
	}
	ticker := time.NewTicker(max(time.Second, min(r.every/10, time.Hour)))
	defer ticker.Stop()
	for {
		r.check(time.Now())
		select {
		case <-stop:
			return
		case <-ticker.C:
		}
	}
}

// check raises the serials that are due at now. In a Raft cluster only the
// leader does; the other nodes keep track, so that a new leader knows the age.
func (r *serialRenewer) check(now time.Time) {
	seen := make(map[string]seenSerial, len(r.seen))
	changed, pending := false, false
	for _, name := range r.signed() {
		soa, err := r.zones.SOA(name)
		if err != nil {
			continue // only in a view: not transferred
		}
		s, known := r.seen[name]
		switch {
		case known && s.Serial == soa.Serial && !s.Since.After(now):
		case !known && r.firstRun:
			s = seenSerial{Serial: soa.Serial} // unknown age: due
			changed = true
		default: // a new zone, a changed one, or a clock that was set back
			s = seenSerial{Serial: soa.Serial, Since: now}
			changed = true
		}
		if now.Sub(s.Since) >= r.every {
			if r.cluster != nil && !r.cluster.IsLeader() {
				pending = true
			} else if err := r.raise(name, soa); err != nil {
				pending = true
				r.logger.Warnf("DNSSEC: raising the serial of zone %s, whose signatures on secondaries expire, failed: %v", name, err)
			} else if next, err := r.zones.SOA(name); err == nil {
				r.logger.Infof("DNSSEC: zone %s: serial raised to %d, so that secondaries fetch new signatures", name, next.Serial)
				s = seenSerial{Serial: next.Serial, Since: now}
				changed = true
			}
		}
		seen[name] = s
	}
	changed = changed || len(seen) != len(r.seen)
	r.seen = seen
	r.firstRun = r.firstRun && pending
	if !changed {
		return
	}
	data, err := json.Marshal(r.seen)
	if err == nil {
		err = util.AtomicWriteFile(r.path, data)
	}
	if err != nil {
		r.logger.Warnf("DNSSEC: writing %s failed: %v", r.path, err)
	}
}

// raise sets a SOA field to the value it has, which only raises the serial.
func (r *serialRenewer) raise(name string, soa zone.SOARecord) error {
	u := zone.SOAUpdate{Refresh: &soa.Refresh}
	if r.cluster != nil {
		return r.cluster.ProposeUpdateSOA(name, u)
	}
	_, err := r.zones.UpdateSOA(name, u)
	return err
}

// signedZoneNames returns the zones that the server signs online, those only in
// a view included.
func (h *integratedHandler) signedZoneNames() []string {
	h.zoneSignersMu.RLock()
	defer h.zoneSignersMu.RUnlock()
	var names []string
	for name, signer := range h.zoneSigners {
		if signer != nil && len(signer.GetKeys()) > 0 {
			names = append(names, name)
		}
	}
	return names
}
