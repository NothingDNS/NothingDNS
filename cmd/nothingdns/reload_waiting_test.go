package main

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/server"
	"github.com/nothingdns/nothingdns/internal/upstream"
)

// stuckWriter is a client that does not read its answer until gate is closed.
type stuckWriter struct {
	*captureWriter
	entered, gate chan struct{}
}

func (w *stuckWriter) Write(m *protocol.Message) (int, error) {
	close(w.entered)
	<-w.gate
	return w.captureWriter.Write(m)
}

func returnsSoon(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s waits for a request in progress", what)
	}
}

// F1031: a reload does not wait for requests in progress, and requests do not
// wait for a reload.
func TestReloadDoesNotWaitForRequests(t *testing.T) {
	reloadAndAsk := func(t *testing.T, h *integratedHandler) {
		t.Helper()
		next := *h.config
		cfg := h.config
		returnsSoon(t, "the reload", func() { commitLoadedConfig(&next, &sync.RWMutex{}, &cfg, h) })
		returnsSoon(t, "a local answer", func() {
			w := newCaptureWriter("192.0.2.11", "udp")
			h.ServeDNS(w, newTestQuery(t, "localhost.", protocol.TypeA))
			if w.msg == nil || len(w.msg.Answers) == 0 {
				t.Error("no local answer")
			}
		})
	}

	t.Run("client that does not read", func(t *testing.T) {
		h := newTestHandler()
		h.publish() // as the server does
		w := &stuckWriter{newCaptureWriter("192.0.2.10", "tcp"), make(chan struct{}), make(chan struct{})}
		done := make(chan struct{})
		go func() { defer close(done); h.ServeDNS(w, newTestQuery(t, "localhost.", protocol.TypeA)) }()
		defer func() { close(w.gate); <-done }()
		<-w.entered
		reloadAndAsk(t, h)
	})

	t.Run("silent upstream", func(t *testing.T) {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		uc, err := upstream.NewClient(upstream.Config{Servers: []string{pc.LocalAddr().String()}, Timeout: 20 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		defer uc.Close()
		h := newTestHandler()
		h.upstream = uc
		h.publish()
		w := newCaptureWriter("192.0.2.10", "udp")
		done := make(chan struct{})
		go func() { defer close(done); h.ServeDNS(w, newTestQuery(t, "www.example.", protocol.TypeA)) }()
		buf := make([]byte, 1500)
		n, from, err := pc.ReadFrom(buf) // the request now waits for the upstream
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			q, err := protocol.UnpackMessage(buf[:n])
			if err != nil {
				t.Fatal(err)
			}
			q.Header.Flags.QR = true
			q.Header.Flags.RCODE = protocol.RcodeNameError
			q.Additionals, q.Header.ARCount = nil, 0
			out := make([]byte, 1500)
			m, err := q.Pack(out)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = pc.WriteTo(out[:m], from)
			<-done
			if w.msg == nil || w.msg.Header.Flags.RCODE != protocol.RcodeNameError {
				t.Errorf("the request in progress got %+v, want the upstream's NXDOMAIN", w.msg)
			}
		}()
		reloadAndAsk(t, h)
	})
}

// F1031: a request that reads a setting while a reload is waiting must not
// deadlock with it (a forwarded UPDATE did: it took the read lock twice).
func TestRequestReadsSettingsDuringReload(t *testing.T) {
	h := newTestHandler()
	entered, gate, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	h.pipeline = &Pipeline{stages: []Stage{func(context.Context, *query, server.ResponseWriter) (bool, error) {
		close(entered)
		<-gate
		h.forwardUpdatesEnabled()
		return true, nil
	}}}
	go func() {
		defer close(done)
		h.ServeDNS(newCaptureWriter("192.0.2.10", "tcp"), newTestQuery(t, "example.", protocol.TypeSOA))
	}()
	<-entered
	reloaded := make(chan struct{})
	go func() {
		defer close(reloaded)
		next, cfg := *h.config, h.config
		commitLoadedConfig(&next, &sync.RWMutex{}, &cfg, h)
	}()
	// Either the reload is through, or it waits for the request.
	for waiting := false; !waiting; {
		select {
		case <-reloaded:
			waiting = true
		default:
			if waiting = !h.runtimeMu.TryRLock(); !waiting {
				h.runtimeMu.RUnlock()
				time.Sleep(time.Millisecond)
			}
		}
	}
	close(gate)
	for _, c := range []chan struct{}{done, reloaded} {
		select {
		case <-c:
		case <-time.After(5 * time.Second):
			t.Fatal("the request and the reload wait for each other")
		}
	}
}

// F1031: once published, a change reaches the requests that start after it, and
// a request keeps the set it has read.
func TestPublishedSettingsChange(t *testing.T) {
	h := newTestHandler()
	h.publish()
	before := h.live()
	if before != h.live() {
		t.Fatal("live copies the settings on every call")
	}
	next, cfg := *h.config, h.config
	next.IDNA.Enabled = !before.idnaEnabled
	commitLoadedConfig(&next, &sync.RWMutex{}, &cfg, h)
	if got := h.live(); got.config != &next || got.idnaEnabled == before.idnaEnabled {
		t.Fatal("the reloaded settings are not in force")
	}
	if before.config == &next {
		t.Fatal("a set in use was changed")
	}
}
