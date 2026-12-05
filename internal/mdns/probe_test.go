package mdns

import (
	"strings"
	"testing"

	"github.com/nothingdns/nothingdns/internal/protocol"
)

// probeQuestions returns the lower-cased question names of the queries in msgs.
func probeQuestions(msgs []*protocol.Message) []string {
	var out []string
	for _, m := range msgs {
		if m.Header.Flags.QR {
			continue
		}
		for _, q := range m.Questions {
			out = append(out, strings.ToLower(q.Name.String()))
		}
	}
	return out
}

// TestServiceProbesInstanceName (F917): a service claims SRV/TXT at its
// instance name, so that is the name it probes (RFC 6762 §8.1). Its HostName
// is only the SRV target, owned by that host.
func TestServiceProbesInstanceName(t *testing.T) {
	r, sink := rgHarness(t, true)
	if err := r.RegisterService(testWebService()); err != nil {
		t.Fatal(err)
	}
	got := probeQuestions(rgDrain(t, sink))
	if len(got) != 3 {
		t.Fatalf("probe questions %v, want 3", got)
	}
	for _, n := range got {
		if n != "webserver._http._tcp.local." {
			t.Fatalf("probe question %q, want webserver._http._tcp.local.", n)
		}
	}
}
