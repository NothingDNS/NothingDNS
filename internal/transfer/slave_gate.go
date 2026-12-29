package transfer

import (
	"context"
	"sync"
	"time"
)

// maxTransfersPerMaster is how many zones are transferred from one master at
// the same time. All zones start at once, and masters limit the transfers and
// the connections of one client: those above the limit failed and waited for
// retry_interval, 5 minutes by default (F1058). BIND allows 10 outgoing
// transfers unless transfers-out says otherwise.
const maxTransfersPerMaster = 10

// masterGate admits maxTransfersPerMaster transfers at a time to one master.
type masterGate struct {
	slots chan struct{}

	mu       sync.Mutex
	failedAt time.Time // last time the master could not be reached or was silent
	failure  error
	okAt     time.Time // last other outcome
}

func (sm *SlaveManager) gateFor(master string) *masterGate {
	sm.gatesMu.Lock()
	defer sm.gatesMu.Unlock()
	g := sm.gates[master]
	if g == nil {
		g = &masterGate{slots: make(chan struct{}, maxTransfersPerMaster)}
		sm.gates[master] = g
	}
	return g
}

// enter waits for a turn; after a nil result the caller must call leave. If
// the master turned out to be dead while the caller waited, it gets that
// failure: with many zones each would otherwise wait for its own timeout in
// turn, and reach its next master only after that.
func (g *masterGate) enter(ctx context.Context) error {
	since := time.Now()
	select {
	case g.slots <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.failedAt.After(since) && !g.okAt.After(since) {
		<-g.slots
		return g.failure
	}
	return nil
}

// leave ends a turn that had the result err.
func (g *masterGate) leave(err error) {
	g.mu.Lock()
	if err != nil && (isDialError(err) || isTimeout(err)) {
		g.failedAt, g.failure = time.Now(), err
	} else {
		g.okAt = time.Now()
	}
	g.mu.Unlock()
	<-g.slots
}
