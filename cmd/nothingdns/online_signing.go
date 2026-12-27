// NothingDNS - which zones and keys are used to sign answers online

package main

import (
	"github.com/nothingdns/nothingdns/internal/dnssec"
	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/zone"
)

// signerOf returns the online signer for answers from z, or nil. A zone that
// carries its own signatures has none, also when dnssec.signing is on: its
// DNSKEY RRset names the keys it was signed with, so signatures made here with
// the server's keys were Bogus (F970). Signers are kept by origin, and another
// zone of that name (in a view) may need one, so the zone itself is asked.
func (h *integratedHandler) signerOf(z *zone.Zone) *dnssec.Signer {
	h.zoneSignersMu.RLock()
	signer := h.zoneSigners[z.Origin]
	h.zoneSignersMu.RUnlock()
	if signer == nil || zonePresigned(z) {
		return nil
	}
	return signer
}

// signOnline returns the RRSIGs of rrs, one RRset, made with the keys
// dnssec.Signer.SignZone uses: every active KSK for the DNSKEY RRset, every
// active ZSK for other data; keys of one type only sign both. One key picked
// from a map signed instead, so while two KSKs are configured for a rollover a
// validator that knows one of them found the zone Bogus now and then, a zone
// with a single key was served without signatures, and with two algorithms only
// one signed (RFC 4035 §2.2) (F969).
func (h *integratedHandler) signOnline(signer *dnssec.Signer, rrs []*protocol.ResourceRecord) []*protocol.ResourceRecord {
	if signer == nil || len(rrs) == 0 {
		return nil
	}
	var keys []*dnssec.SigningKey
	if rrs[0].Type != protocol.TypeDNSKEY {
		keys = signer.GetActiveZSKs()
	}
	if len(keys) == 0 {
		keys = signer.DNSKEYSigningKeys()
	}
	inception, expiration := signer.SignatureWindow() // signature_validity (F975)
	var out []*protocol.ResourceRecord
	for _, key := range keys {
		rrsig, err := signer.SignRRSet(rrs, key,
			dnssecSignatureUnixTime(inception), dnssecSignatureUnixTime(expiration))
		if err != nil {
			// The answer still goes out; without the signature a validator
			// calls it Bogus, so make the reason visible.
			h.logger.Warnf("Failed to sign %s RRset of %s with key %d: %v", typeToString(rrs[0].Type), rrs[0].Name.String(), key.KeyTag, err)
			continue
		}
		if rrsig != nil {
			out = append(out, rrsig)
		}
	}
	return out
}
