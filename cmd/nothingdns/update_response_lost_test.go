package main

import (
	"errors"
	"sync/atomic"
	"testing"

	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/transfer"
	"github.com/nothingdns/nothingdns/internal/zone"
)

// lostClientWriter fails every write, as for a client that reset its connection.
type lostClientWriter struct{ *captureWriter }

func (w lostClientWriter) Write(*protocol.Message) (int, error) {
	return 0, errors.New("connection reset by peer")
}

// updateSideEffects sends one signed UPDATE through the pipeline of a fresh
// handler, shuts the DDNS handler down and returns how often the zone was
// handed to persistence. Close waits for the event consumer, if there is one.
func updateSideEffects(t *testing.T, clientLost bool) int32 {
	t.Helper()
	h := newTestHandler()
	h.zoneManager = zone.NewManager()
	z := xfrTSIGZone(0)
	h.zones["example.com."] = z
	key := &transfer.TSIGKey{Name: "upd-key.", Algorithm: transfer.HmacSHA256, Secret: ddnsPolSecret}
	ddns := transfer.NewDynamicDNSHandler(h.zones)
	ddns.SetZonesMu(&h.zonesMu)
	ks := transfer.NewKeyStore()
	ks.AddKey(key)
	ddns.SetKeyStore(ks)
	ddns.AllowKeyUpdate("upd-key.", "example.com.")
	h.transfer.DDNSHandler = ddns
	var persisted atomic.Int32
	h.zoneManager.SetMutationHook(func(string, bool) { persisted.Add(1) })

	msg := &protocol.Message{
		Header:      protocol.Header{ID: 944, Flags: protocol.Flags{Opcode: protocol.OpcodeUpdate}},
		Questions:   []*protocol.Question{{Name: ddnsPolName(t, "example.com."), QType: protocol.TypeSOA, QClass: protocol.ClassIN}},
		Authorities: []*protocol.ResourceRecord{ddnsPolAdd(t, "new.example.com.", "192.0.2.65")},
	}
	tsigRR, err := transfer.SignMessage(msg, key, 300)
	if err != nil {
		t.Fatal(err)
	}
	msg.Additionals = append(msg.Additionals, tsigRR)
	buf := make([]byte, 65535)
	n, err := msg.Pack(buf)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := protocol.UnpackMessage(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	cw := newCaptureWriter("127.0.0.1", "tcp")
	if clientLost {
		h.ServeDNS(lostClientWriter{cw}, wire)
	} else {
		h.ServeDNS(cw, wire)
	}
	z.RLock()
	applied := len(z.Records["new.example.com."]) == 1
	z.RUnlock()
	if !applied {
		t.Fatal("the UPDATE was not applied")
	}
	ddns.Close()
	return persisted.Load()
}

// F944: when the response to the first UPDATE since the start (or a reload)
// could not be written, the change was served but never journaled or persisted.
func TestUPDATE_PersistedWhenTheResponseIsLost(t *testing.T) {
	for _, clientLost := range []bool{false, true} {
		if got := updateSideEffects(t, clientLost); got != 1 {
			t.Errorf("client lost %v: zone persisted %d times, want 1", clientLost, got)
		}
	}
}
