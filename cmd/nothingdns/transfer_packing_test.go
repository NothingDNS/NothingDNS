package main

import (
	"fmt"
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

// NothingDNS 1.6.4 and older refuse a message with more than 512 answer
// records, so a zone of small records must not get there (F1056).
func TestTransferMessagesFitOlderSecondaries(t *testing.T) {
	var records []*protocol.ResourceRecord
	for i := range 3000 {
		records = append(records, &protocol.ResourceRecord{Name: mustParseName(t, fmt.Sprintf("h%d.", i)), Type: protocol.TypeA,
			Class: protocol.ClassIN, TTL: 60, Data: &protocol.RDataA{Address: [4]byte{192, 0, 2, 1}}})
	}
	w := &answerCounter{captureWriter: newCaptureWriter("127.0.0.1", "tcp")}
	if err := writeTransferStream(w, newTestQuery(t, "test1.", protocol.TypeAXFR), records, nil); err != nil {
		t.Fatal(err)
	}
	total := 0
	for i, n := range w.answers {
		total += n
		if n > 512 {
			t.Errorf("message %d has %d records, want at most 512", i, n)
		}
	}
	if total != len(records) {
		t.Errorf("%d records, want %d", total, len(records))
	}
}

// answerCounter records how many answer records each message has.
type answerCounter struct {
	*captureWriter
	answers []int
}

func (w *answerCounter) Write(m *protocol.Message) (int, error) {
	w.answers = append(w.answers, len(m.Answers))
	return w.captureWriter.Write(m)
}
