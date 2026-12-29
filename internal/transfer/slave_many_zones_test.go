package transfer

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/nothingdns/nothingdns/internal/protocol"
)

// fakeMaster answers every AXFR with answer(zone); a nil answer means silence.
// It records how many connections were open at the same time.
type fakeMaster struct {
	addr      string
	mu        sync.Mutex
	open, max int
	asked     chan struct{}
}

func newFakeMaster(t *testing.T, answer func(origin *protocol.Name) []*protocol.ResourceRecord) *fakeMaster {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m := &fakeMaster{addr: ln.Addr().String(), asked: make(chan struct{}, 10000)}
	done := make(chan struct{})
	t.Cleanup(func() { close(done); _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			m.mu.Lock()
			m.open++
			m.max = max(m.max, m.open)
			m.mu.Unlock()
			go func() {
				defer func() {
					m.mu.Lock()
					m.open--
					m.mu.Unlock()
					_ = c.Close()
				}()
				var l [2]byte
				if _, err := io.ReadFull(c, l[:]); err != nil {
					return
				}
				buf := make([]byte, binary.BigEndian.Uint16(l[:]))
				if _, err := io.ReadFull(c, buf); err != nil {
					return
				}
				q, err := protocol.UnpackMessage(buf)
				if err != nil {
					return
				}
				m.asked <- struct{}{}
				if answer == nil {
					<-done
					return
				}
				resp := &protocol.Message{
					Header:    protocol.Header{ID: q.Header.ID, Flags: protocol.Flags{QR: true, AA: true}},
					Questions: q.Questions,
					Answers:   answer(q.Questions[0].Name),
				}
				out := make([]byte, 2+65535)
				n, err := resp.Pack(out[2:])
				if err != nil {
					return
				}
				binary.BigEndian.PutUint16(out, uint16(n))
				_, _ = c.Write(out[:2+n])
			}()
		}
	}()
	return m
}

func fakeZone(t *testing.T, origin *protocol.Name, hosts int) []*protocol.ResourceRecord {
	t.Helper()
	soa := &protocol.ResourceRecord{Name: origin, Type: protocol.TypeSOA, Class: protocol.ClassIN, TTL: 60,
		Data: &protocol.RDataSOA{MName: origin, RName: origin, Serial: 7, Refresh: 3600, Retry: 600, Expire: 86400, Minimum: 60}}
	out := []*protocol.ResourceRecord{soa}
	for i := range hosts {
		name, err := protocol.ParseName(fmt.Sprintf("h%d.%s", i, origin))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, &protocol.ResourceRecord{Name: name, Type: protocol.TypeA, Class: protocol.ClassIN, TTL: 60,
			Data: &protocol.RDataA{Address: [4]byte{192, 0, 2, 1}}})
	}
	return append(out, soa)
}

// A message of a transfer may hold any number of records; BIND puts more than
// 512 small ones into one (F1055).
func TestTransferClientsAcceptManyRecordsPerMessage(t *testing.T) {
	const hosts = 2000
	m := newFakeMaster(t, func(o *protocol.Name) []*protocol.ResourceRecord { return fakeZone(t, o, hosts) })
	axfr, err := NewAXFRClient(m.addr).Transfer("many.test1.", nil)
	if err != nil || len(axfr) != hosts+2 {
		t.Errorf("AXFR: EXPECTED %d records, ACTUAL %d, %v", hosts+2, len(axfr), err)
	}
	ixfr, err := NewIXFRClient(m.addr).Transfer("many.test1.", 1, nil)
	if err != nil || len(ixfr) != hosts+2 {
		t.Errorf("IXFR: EXPECTED %d records, ACTUAL %d, %v", hosts+2, len(ixfr), err)
	}
}

// Stop ends the transfers in progress instead of waiting for their masters
// (F1057).
func TestSlaveManagerStopEndsTransfers(t *testing.T) {
	m := newFakeMaster(t, nil)
	sm := NewSlaveManager(nil)
	sm.Start()
	for i := range 2 * maxTransfersPerMaster { // running and waiting ones
		if err := sm.AddSlaveZone(SlaveZoneConfig{ZoneName: fmt.Sprintf("z%d.test1.", i), Masters: []string{m.addr, m.addr}, Timeout: time.Minute}); err != nil {
			t.Fatal(err)
		}
	}
	<-m.asked
	stopped := make(chan struct{})
	go func() { sm.Stop(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("EXPECTED Stop to return, ACTUAL it waits for the master")
	}
}

// All zones start at once, but not all at one master (F1058).
func TestSlaveManagerLimitsTransfersPerMaster(t *testing.T) {
	const zones = 100
	m := newFakeMaster(t, func(o *protocol.Name) []*protocol.ResourceRecord {
		time.Sleep(20 * time.Millisecond) // long enough for the others to arrive
		return fakeZone(t, o, 1)
	})
	sm := NewSlaveManager(nil)
	sm.Start()
	defer sm.Stop()
	for i := range zones {
		if err := sm.AddSlaveZone(SlaveZoneConfig{ZoneName: fmt.Sprintf("z%d.test1.", i), Masters: []string{m.addr}}); err != nil {
			t.Fatal(err)
		}
	}
	awaitSerial7(t, sm, zones)
	m.mu.Lock()
	defer m.mu.Unlock()
	// One more per slot: the master may see the old connection end late.
	if m.max > 2*maxTransfersPerMaster {
		t.Errorf("EXPECTED about %d connections at a time, ACTUAL %d", maxTransfersPerMaster, m.max)
	}
}

// Zones that wait for a turn at a silent master do not each wait for its
// timeout before they ask the next one.
func TestSlaveManagerManyZonesSilentFirstMaster(t *testing.T) {
	const zones, timeout = 100, time.Second
	dead := newFakeMaster(t, nil)
	good := newFakeMaster(t, func(o *protocol.Name) []*protocol.ResourceRecord { return fakeZone(t, o, 1) })
	sm := NewSlaveManager(nil)
	sm.Start()
	defer sm.Stop()
	start := time.Now()
	for i := range zones {
		if err := sm.AddSlaveZone(SlaveZoneConfig{ZoneName: fmt.Sprintf("z%d.test1.", i), Masters: []string{dead.addr, good.addr}, Timeout: timeout}); err != nil {
			t.Fatal(err)
		}
	}
	awaitSerial7(t, sm, zones)
	if d := time.Since(start); d > 5*timeout {
		t.Errorf("EXPECTED about %v, ACTUAL %v", timeout, d)
	}
}

func awaitSerial7(t *testing.T, sm *SlaveManager, zones int) {
	t.Helper()
	have := 0
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		have = 0
		for _, sz := range sm.GetAllSlaveZones() {
			if sz.GetLastSerial() == 7 {
				have++
			}
		}
		if have == zones {
			return
		}
	}
	t.Fatalf("EXPECTED %d transferred zones, ACTUAL %d", zones, have)
}
