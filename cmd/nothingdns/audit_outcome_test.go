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
