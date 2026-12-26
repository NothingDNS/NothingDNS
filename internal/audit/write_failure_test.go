package audit

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nothingdns/nothingdns/internal/util"
)

// scriptedWriter accepts at most limits[i] bytes of write i and fails it if
// that is not all of them; later writes succeed. A negative limit is no limit.
type scriptedWriter struct {
	buf    bytes.Buffer
	limits []int
}

func (w *scriptedWriter) Write(p []byte) (int, error) {
	limit := -1
	if len(w.limits) > 0 {
		limit, w.limits = w.limits[0], w.limits[1:]
	}
	if limit >= 0 && limit < len(p) {
		w.buf.Write(p[:limit])
		return limit, errors.New("no space left on device")
	}
	return w.buf.Write(p)
}

func captureServerLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := util.GetDefaultLogger()
	util.SetDefaultLogger(util.NewLogger(util.WARN, util.TextFormat, &buf))
	t.Cleanup(func() { util.SetDefaultLogger(prev) })
	return &buf
}

func logNames(al *AuditLogger, names ...string) {
	for _, n := range names {
		al.LogQuery(QueryAuditEntry{Timestamp: "T", QueryName: n, QueryType: "A"})
		al.Sync()
	}
}

// F942: after a write that stopped partway, the next entry was glued to the
// fragment, so one line held two entries.
func TestAuditLogger_PartialWriteKeepsNextEntryOnItsOwnLine(t *testing.T) {
	captureServerLog(t)
	entry := func(n string) string {
		return formatQueryAuditLine(QueryAuditEntry{Timestamp: "T", QueryName: n, QueryType: "A"})
	}
	for _, tc := range []struct {
		name   string
		limits []int
		want   []string
	}{
		{"no failure", nil, []string{entry("one."), entry("two."), entry("three.")}},
		{"nothing written", []int{0}, []string{entry("two."), entry("three.")}},
		{"partly written", []int{20}, []string{entry("one.")[:20], entry("two."), entry("three.")}},
		{"still full after a fragment", []int{20, 0}, []string{entry("one.")[:20], entry("three.")}},
		{"only the newline fits", []int{20, 1}, []string{entry("one.")[:20], entry("three.")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &scriptedWriter{limits: tc.limits}
			al := newTestAuditLogger(w)
			logNames(al, "one.", "two.", "three.")
			al.Close()
			got := strings.Split(strings.TrimSuffix(w.buf.String(), "\n"), "\n")
			if !slices.Equal(got, tc.want) {
				t.Errorf("log lines:\n got %q\nwant %q", got, tc.want)
			}
		})
	}
}

// F941: entries that could not be written were lost without a trace in the
// server log.
func TestAuditLogger_ReportsLostEntries(t *testing.T) {
	log := captureServerLog(t)
	al := newTestAuditLogger(&scriptedWriter{limits: []int{0, 20, 0}})
	logNames(al, "one.")
	if got := log.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, "1 could not be written") || !strings.Contains(got, "no space left on device") {
		t.Fatalf("server log after the first failure: %q", got)
	}
	// Further losses within the interval are held back, not repeated per write.
	logNames(al, "two.", "three.", "four.")
	if got := strings.Count(log.String(), "\n"); got != 1 {
		t.Fatalf("%d warnings within the interval, want 1: %q", got, log.String())
	}
	al.Close()
	if got := log.String(); strings.Count(got, "\n") != 2 || !strings.Contains(got, "2 could not be written") {
		t.Errorf("server log after Close: %q", got)
	}
}

// F941: the same for entries dropped because the queue was full.
func TestAuditLogger_ReportsDroppedEntries(t *testing.T) {
	log := captureServerLog(t)
	w := &blockingWriter{entered: make(chan struct{}), release: make(chan struct{})}
	al := newTestAuditLogger(w)
	al.LogQuery(QueryAuditEntry{QueryName: "first."})
	select {
	case <-w.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("background writer never reached Write")
	}
	for range auditQueueSize + 7 {
		al.LogQuery(QueryAuditEntry{QueryName: "x."})
	}
	close(w.release)
	al.Close()
	if got := log.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, ": 7 were dropped") {
		t.Errorf("server log: %q", got)
	}
}

func TestAuditLogger_NoReportWithoutLoss(t *testing.T) {
	log := captureServerLog(t)
	al := newTestAuditLogger(&scriptedWriter{})
	logNames(al, "one.", "two.")
	al.Close()
	if log.Len() != 0 {
		t.Errorf("server log: %q", log.String())
	}
}
