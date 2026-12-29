package main

import (
	"sync/atomic"
	"testing"

	"github.com/nothingdns/nothingdns/internal/protocol"
)

// F1030: beyond the limit a query is answered at once and asks no server.
func TestLookupLimit(t *testing.T) {
	var asked atomic.Int32
	h := failHandler(t, protocol.RcodeSuccess, &asked)
	h.lookups.running.Store(maxLookups)
	if m := failAsk(t, h, "www.example."); m.Header.Flags.RCODE != protocol.RcodeServerFailure || asked.Load() != 0 {
		t.Fatalf("at the limit: rcode %d after %d upstream queries, want SERVFAIL after none", m.Header.Flags.RCODE, asked.Load())
	}
	h.lookups.end()
	// The refused query is not remembered as a failure of the name.
	if m := failAsk(t, h, "www.example."); m.Header.Flags.RCODE != protocol.RcodeSuccess || asked.Load() != 1 {
		t.Fatalf("below the limit: rcode %d after %d upstream queries, want an answer after one", m.Header.Flags.RCODE, asked.Load())
	}
	if n := h.lookups.running.Load(); n != maxLookups-1 {
		t.Fatalf("%d lookups counted after the end, want %d", n, maxLookups-1)
	}
}
