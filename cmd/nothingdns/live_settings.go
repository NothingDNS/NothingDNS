package main

import (
	"github.com/nothingdns/nothingdns/internal/config"
	"github.com/nothingdns/nothingdns/internal/dnscookie"
	"github.com/nothingdns/nothingdns/internal/dnssec"
	"github.com/nothingdns/nothingdns/internal/filter"
	"github.com/nothingdns/nothingdns/internal/resolver"
	"github.com/nothingdns/nothingdns/internal/upstream"
	"github.com/nothingdns/nothingdns/internal/zone"
)

// liveSettings is one immutable set of the handler fields that a reload
// replaces. Request code reads them from live(), never from the handler, and
// holds no lock while it works: a request can wait long for another server or
// for a client that does not read, and a reload that waited for it stopped all
// other queries too (F1031).
//
// Read live() once per function: a nil check and the use after it must see the
// same set. A request that is in progress during a reload may finish with
// replaced components, so these must keep working after they are stopped.
type liveSettings struct {
	config       *config.Config
	upstream     *upstream.Client
	loadBalancer *upstream.LoadBalancer
	resolver     *resolver.Resolver
	validator    *dnssec.Validator
	splitHorizon *filter.SplitHorizon
	viewZones    map[string]map[string]*zone.Zone
	idnaEnabled  bool
	cookieJar    *dnscookie.CookieJar
	security     SecurityComponents
}

// live returns the settings in force. Before publish (start-up, unit tests)
// they are read from the handler's fields.
func (h *integratedHandler) live() *liveSettings {
	if s := h.published.Load(); s != nil {
		return s
	}
	h.runtimeMu.RLock()
	defer h.runtimeMu.RUnlock()
	return h.collectSettings()
}

// publish makes the current fields the settings in force; from then on only
// changeSettings may change them. Called once, before queries are served.
func (h *integratedHandler) publish() {
	h.runtimeMu.Lock()
	defer h.runtimeMu.Unlock()
	h.published.Store(h.collectSettings())
}

// changeSettings runs change, which sets handler fields, and puts the result
// in force for every request that starts afterwards. change must not call
// live.
func (h *integratedHandler) changeSettings(change func()) {
	h.runtimeMu.Lock()
	defer h.runtimeMu.Unlock()
	change()
	if h.published.Load() != nil {
		h.published.Store(h.collectSettings())
	}
}

// collectSettings copies the fields; the caller holds runtimeMu.
func (h *integratedHandler) collectSettings() *liveSettings {
	return &liveSettings{
		config:       h.config,
		upstream:     h.upstream,
		loadBalancer: h.loadBalancer,
		resolver:     h.resolver,
		validator:    h.validator,
		splitHorizon: h.splitHorizon,
		viewZones:    h.viewZones,
		idnaEnabled:  h.idnaEnabled,
		cookieJar:    h.cookieJar,
		security:     h.security,
	}
}
