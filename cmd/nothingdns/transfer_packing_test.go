package main

import (
	"testing"

	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/transfer"
)

// Transfers carry many records per message (RFC 5936 §2.2): one message per
// record made a large zone slow to transfer and to sign (F1046).
func TestTransferPacksRecordsIntoMessages(t *testing.T) {
	key := xfrTSIGKey()
	addr := xfrTSIGMaster(t, xfrTSIGMasterOpts{keyed: true, extraHosts: 1000})
	reqMAC, msgs := xfrRawAXFR(t, addr, key, true, false)
	records := 0
	for i, m := range msgs {
		records += len(m.Answers)
		if m.WireLength() > transferMessageSize+1024 {
			t.Errorf("message %d has %d bytes", i, m.WireLength())
		}
		if n := len(m.Additionals); n == 0 || m.Additionals[n-1].Type != protocol.TypeTSIG {
			t.Errorf("message %d: TSIG is not the last record", i)
		}
	}
	if records != 1005 {
		t.Errorf("%d records, want 1005", records)
	}
	if len(msgs) < 2 || len(msgs) > 20 {
		t.Errorf("%d messages for %d records, want a few", len(msgs), records)
	}
	if err := transfer.VerifyMessage(msgs[0], key, reqMAC); err != nil {
		t.Errorf("first message: %v", err)
	}
}
