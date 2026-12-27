package main

import (
	"net"

	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/zone"
)

// geoRecord returns the record a GeoDNS rule gives the client for (name,
// qtype), a name z is authoritative for, or nil when the zone's own data
// answers. A CNAME rule answers other types too, as a CNAME in the zone would
// (RFC 1034 §3.6.2), except where the zone has data of that type and at the
// apex, which holds the SOA and NS records (F963).
//
// Every path that answers from a zone must ask here before the zone's data,
// also at the end of a CNAME chain (F962).
func (h *integratedHandler) geoRecord(z *zone.Zone, name string, qtype uint16, client net.IP) *zone.Record {
	geo := h.security.GeoEngine
	if geo == nil || client == nil {
		return nil
	}
	rtype := typeToString(qtype)
	rdata := geo.Resolve(name, rtype, client)
	if rdata == "" && qtype != protocol.TypeCNAME && qtype != protocol.TypeANY &&
		canonicalize(name) != canonicalize(z.Origin) && geo.HasRule(name, "CNAME") &&
		len(z.Lookup(name, rtype)) == 0 {
		rtype = "CNAME"
		rdata = geo.Resolve(name, rtype, client)
	}
	if rdata == "" {
		return nil
	}
	if rtype == "CNAME" {
		// A rule is not part of a zone file: its names are absolute, the root
		// dot is optional.
		rdata = canonicalize(rdata)
	}
	return &zone.Record{Name: name, Type: rtype, TTL: z.DefaultTTL, Class: "IN", RData: rdata}
}

// chaseCNAMEForClient follows a CNAME chain from name for a qtype query. view
// holds the zones of a split-horizon view, nil means all local zones: a CNAME
// must be followed inside the view that answered, or one horizon's aliases
// would resolve against another horizon's data. GeoDNS rules apply for client:
// a CNAME rule supplies the next link, any other rule for qtype ends the chain.
//
// The caller must not hold zonesMu.
func (h *integratedHandler) chaseCNAMEForClient(name string, view map[string]*zone.Zone, qtype uint16, client net.IP) cnameChainResult {
	return chaseCNAMEChain(name, func(current string) (*zone.Record, *zone.Zone) {
		zones := view
		if zones == nil {
			h.zonesMu.RLock()
			defer h.zonesMu.RUnlock()
			zones = h.localZonesLocked()
		}
		if z := authoritativeZoneIn(zones, current); z != nil {
			if _, _, _, cut := nameAuthority(z, current, qtype); !cut {
				if rec := h.geoRecord(z, current, qtype, client); rec != nil {
					if rec.Type == "CNAME" && qtype != protocol.TypeCNAME {
						return rec, z
					}
					return nil, nil
				}
			}
		}
		return findCNAMEIn(zones, current)
	})
}
