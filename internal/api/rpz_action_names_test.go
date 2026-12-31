package api

import (
	"testing"

	"github.com/nothingdns/nothingdns/internal/rpz"
)

// "passthru" and "tcp-only" are the names policy files use. The API read them
// as NXDOMAIN, so an exemption blocked the name instead.
func TestParseActionPolicyFileNames(t *testing.T) {
	for name, want := range map[string]rpz.PolicyAction{
		"passthru": rpz.ActionPassThrough, "rpz-passthru.": rpz.ActionPassThrough, "PASSTHROUGH": rpz.ActionPassThrough,
		"tcp-only": rpz.ActionTCPOnly, "rpz-tcp-only.": rpz.ActionTCPOnly, "tcponly": rpz.ActionTCPOnly,
		"rpz-drop": rpz.ActionDrop, " drop ": rpz.ActionDrop, "": rpz.ActionNXDOMAIN, "other": rpz.ActionNXDOMAIN,
	} {
		if got := parseAction(name); got != want {
			t.Errorf("parseAction(%q) = %v, want %v", name, got, want)
		}
	}
}
