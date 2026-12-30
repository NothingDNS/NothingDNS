package main

import (
	"strings"
	"testing"

	"github.com/nothingdns/nothingdns/internal/protocol"
)

func TestDigArgumentBoundaries(t *testing.T) {
	// An invalid port keeps the test local even if validation is skipped.
	for want, args := range map[string][]string{
		"unexpected argument": {"@first", "@127.0.0.1:65536", "example."},
		"invalid name":        {"@127.0.0.1:65536", "example.."},
	} {
		if err := cmdDig(args); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v: want %q, got %v", args, want, err)
		}
	}
}

func TestDigOperationMatch(t *testing.T) {
	q, err := protocol.NewQuery(1, "example.", protocol.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Release()
	r := q.Copy()
	defer r.Release()
	r.Header.Flags.QR = true
	r.Header.Flags.Opcode = protocol.OpcodeNotify
	if digResponseMatchesQuery(r, q) {
		t.Fatal("NOTIFY response matched QUERY")
	}
}

func TestDigExtendedReply(t *testing.T) {
	m := new(protocol.Message)
	m.SetEDNS0(1232, true)
	m.GetOPT().TTL = protocol.BuildEDNSTTL(1, 0, true, 0)
	m.Answers = []*protocol.ResourceRecord{{Name: protocol.NewName([]string{"a.b"}, true), Class: protocol.ClassCH, Type: protocol.TypeTXT, TTL: 10, Data: &protocol.RDataTXT{Strings: []string{"text"}}}}
	out := captureStdout(t, func() { printDigResponse("a.", "TXT", "localhost", "localhost:53", true, m, 0) })
	for _, want := range []string{"status: BADVERS", "1232", `a\.b.`, "\tCH\tTXT"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %q", want, out)
		}
	}
}
