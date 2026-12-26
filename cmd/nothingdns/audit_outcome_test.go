package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nothingdns/nothingdns/internal/audit"
	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/zone"
)

func newFileAuditLogger(t *testing.T) (*audit.AuditLogger, func() []string) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "query.log")
	al, err := audit.NewAuditLogger(true, file)
	if err != nil {
		t.Fatalf("NewAuditLogger: %v", err)
	}
	t.Cleanup(al.Close)
	// actions returns the action= values written so far.
	return al, func() []string {
		al.Sync()
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("read audit log: %v", err)
		}
		var out []string
		for _, field := range strings.Fields(string(data)) {
			if v, ok := strings.CutPrefix(field, "action="); ok {
				out = append(out, v)
			}
		}
		return out
	}
}

// F939: a NOTIFY answered REFUSED or NOTAUTH was audited as accepted.
func TestNOTIFYAudit_RecordsTheOutcomeSent(t *testing.T) {
	const slave = "slave_zones:\n  - zone_name: example.com\n    masters:\n      - 127.0.0.1:1\n"
	const allow = "transfer:\n  allow_list:\n    - 127.0.0.1/32\n"
	for _, tc := range []struct {
		name, yaml, from string
		rcode            uint8
		action           string
	}{
		{"master", slave, "127.0.0.1", protocol.RcodeSuccess, "accepted"},
		{"not a master", slave, "198.51.100.9", protocol.RcodeRefused, "rejected"},
		{"unknown zone", allow, "127.0.0.1", protocol.RcodeNotAuth, "rejected"},
		{"source not allowed", allow, "198.51.100.9", protocol.RcodeRefused, "rejected"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newNotifyIntakeSlave(t, tc.yaml, map[string]*zone.Zone{})
			al, actions := newFileAuditLogger(t)
			h.auditLogger = al
			if got := sendNotifyIntake(t, h, tc.from, 5); got != tc.rcode {
				t.Fatalf("rcode = %d, want %d", got, tc.rcode)
			}
			if got, want := actions(), []string{"received", tc.action}; !slices.Equal(got, want) {
				t.Errorf("audited actions = %v, want %v", got, want)
			}
		})
	}
}

// F940: a reload that failed was audited as complete.
func TestAuditedReload_RecordsFailure(t *testing.T) {
	boom := errors.New("bad config")
	for _, want := range []error{nil, boom} {
		al, actions := newFileAuditLogger(t)
		if err := auditedReload(al, func() (int, error) { return 1, want }); !errors.Is(err, want) {
			t.Errorf("err = %v, want %v", err, want)
		}
		outcome := "reload.complete"
		if want != nil {
			outcome = "reload.failed"
		}
		if got := actions(); !slices.Equal(got, []string{"reload.start", outcome}) {
			t.Errorf("reload error %v: audited %v", want, got)
		}
	}
	// The audit logger is nil when its file could not be opened.
	if err := auditedReload(nil, func() (int, error) { return 0, boom }); !errors.Is(err, boom) {
		t.Errorf("nil logger: err = %v", err)
	}
}

// F943: the entries of a transfer, NOTIFY or UPDATE carried another request ID
// than the query entry of the same request, so they could not be matched.
func TestAudit_OneRequestIDPerRequest(t *testing.T) {
	const yaml = "slave_zones:\n  - zone_name: example.com\n    masters:\n      - 127.0.0.1:1\n"
	send := func(opcode uint8, qtype uint16) func(*testing.T, *integratedHandler) {
		return func(t *testing.T, h *integratedHandler) {
			q := newTestQuery(t, "example.com.", qtype)
			q.Header.Flags.Opcode = opcode
			h.ServeDNS(newCaptureWriter("127.0.0.1", "tcp"), q)
		}
	}
	for _, tc := range []struct {
		name    string
		send    func(*testing.T, *integratedHandler)
		entries int
	}{
		{"query", send(protocol.OpcodeQuery, protocol.TypeA), 1},
		{"AXFR", send(protocol.OpcodeQuery, protocol.TypeAXFR), 3},
		{"IXFR", send(protocol.OpcodeQuery, protocol.TypeIXFR), 3},
		{"NOTIFY", send(protocol.OpcodeNotify, protocol.TypeSOA), 3},
		{"UPDATE", send(protocol.OpcodeUpdate, protocol.TypeSOA), 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newNotifyIntakeSlave(t, yaml, map[string]*zone.Zone{})
			file := filepath.Join(t.TempDir(), "query.log")
			al, err := audit.NewAuditLogger(true, file)
			if err != nil {
				t.Fatal(err)
			}
			defer al.Close()
			h.auditLogger = al
			tc.send(t, h)
			al.Sync()
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			ids := map[string]bool{}
			for _, field := range strings.Fields(string(data)) {
				if id, ok := strings.CutPrefix(field, "req="); ok {
					ids[id] = true
				}
			}
			if n := strings.Count(string(data), "\n"); n != tc.entries || len(ids) != 1 {
				t.Errorf("%d entries with %d request IDs, want %d with 1:\n%s", n, len(ids), tc.entries, data)
			}
		})
	}
}
