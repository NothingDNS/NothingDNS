package cache

import (
	"net"
	"testing"

	"github.com/nothingdns/nothingdns/internal/protocol"
)

func snapshotMessage(t *testing.T, owner string, octet byte) *protocol.Message {
	t.Helper()
	name, err := protocol.ParseName(owner)
	if err != nil {
		t.Fatal(err)
	}
	msg := &protocol.Message{
		Header:    protocol.Header{ID: uint16(octet), Flags: protocol.Flags{QR: true}},
		Questions: []*protocol.Question{{Name: name.Copy(), QType: protocol.TypeA, QClass: protocol.ClassIN}},
	}
	var addr [4]byte
	copy(addr[:], net.IPv4(192, 0, 2, octet).To4())
	msg.AddAnswer(&protocol.ResourceRecord{
		Name: name, Type: protocol.TypeA, Class: protocol.ClassIN, TTL: 300,
		Data: &protocol.RDataA{Address: addr},
	})
	return msg
}

func TestLoadEnforcesGlobalCapacity_F906(t *testing.T) {
	first := keysForShard(0, 1)[0]
	second := keysForShard(1, 1)[0]

	sourceCfg := DefaultConfig()
	sourceCfg.Capacity = 8
	source := New(sourceCfg)
	firstMsg := snapshotMessage(t, "one.example.", 1)
	secondMsg := snapshotMessage(t, "two.example.", 2)
	source.Set(first, firstMsg, 300)
	source.Set(second, secondMsg, 300)
	entries := source.Save()
	if len(entries) != 2 {
		t.Fatalf("snapshot entries = %d, want 2", len(entries))
	}

	controlCfg := DefaultConfig()
	controlCfg.Capacity = 1
	control := New(controlCfg)
	control.Set(first, firstMsg, 300)
	control.Set(second, secondMsg, 300)
	if got := control.Size(); got != 1 {
		t.Fatalf("CONTROL FAILED: ordinary Set left size %d, want 1", got)
	}
	t.Log("CONTROL OK: ordinary inserts enforce the configured global capacity")

	restored := New(controlCfg)
	restored.Load(entries)
	if got := restored.Size(); got > controlCfg.Capacity {
		t.Logf("EXPECTED: restored size <= configured capacity %d", controlCfg.Capacity)
		t.Logf("ACTUAL: restored size %d", got)
		t.Fatal("PROBLEM CONFIRMED: snapshot loading bypassed global capacity")
	}
	t.Log("PROBLEM NOT REPRODUCED: snapshot loading enforced global capacity")
}

func TestLoadCapacityBoundaries_F906(t *testing.T) {
	keys := []string{keysForShard(0, 1)[0], keysForShard(1, 1)[0], keysForShard(2, 1)[0]}
	sourceCfg := DefaultConfig()
	sourceCfg.Capacity = 8
	source := New(sourceCfg)
	for i, key := range keys {
		msg := snapshotMessage(t, []string{"one.example.", "two.example.", "three.example."}[i], byte(i+1))
		source.Set(key, msg, 300)
	}
	entries := source.Save()
	if len(entries) != 3 {
		t.Fatalf("snapshot entries = %d, want 3", len(entries))
	}

	cfg := DefaultConfig()
	cfg.Capacity = 2
	target := New(cfg)
	target.Load(entries)
	if got := target.Size(); got != 2 {
		t.Fatalf("restored size = %d, want exact capacity 2", got)
	}
	// Re-loading the same snapshot replaces keys instead of growing past the
	// bound, and a zero capacity retains the documented legacy-unbounded mode.
	target.Load(entries)
	if got := target.Size(); got != 2 {
		t.Fatalf("repeated load size = %d, want 2", got)
	}
	unboundedCfg := cfg
	unboundedCfg.Capacity = 0
	unbounded := New(unboundedCfg)
	unbounded.Load(entries)
	if got := unbounded.Size(); got != 3 {
		t.Fatalf("zero-capacity legacy mode restored size = %d, want 3", got)
	}
	t.Log("FIX VERIFIED: initial, repeated, and legacy-unbounded loads honor capacity semantics")
}
