package rpz

import (
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// Start reads files as Load does, and an engine that takes over the rules of
// files it cannot read decides like the one it replaces, with the position and
// priority of its own configuration (F1035).
func TestStartKeepsRulesOfUnreadableFiles(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a.rpz"), filepath.Join(dir, "b.rpz")
	write := func(path, body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(a, "both.example 300 IN CNAME .\ndata.example 300 IN A 192.0.2.1\ndata.example 300 IN A 192.0.2.2\n24.0.2.0.192.rpz-ip 300 IN CNAME .\n")
	write(b, "both.example 300 IN CNAME rpz-passthru.\nns.example.rpz-nsdname 300 IN CNAME .\n")

	loaded := NewEngine(Config{Enabled: true, Files: []string{a, b}})
	if err := loaded.Load(); err != nil {
		t.Fatal(err)
	}
	first := NewEngine(Config{Enabled: true, Files: []string{a, b}})
	first.Start(nil)
	same := func(name string, x, y *Engine) {
		t.Helper()
		if !reflect.DeepEqual(x.qnameRules, y.qnameRules) || !reflect.DeepEqual(x.nsdnameRules, y.nsdnameRules) ||
			!reflect.DeepEqual(x.respIPRules, y.respIPRules) || !reflect.DeepEqual(x.respActions, y.respActions) {
			t.Errorf("%s: the rules differ", name)
		}
	}
	same("Start and Load", loaded, first)

	// a is gone, and b holds a line that cannot be read after a valid one.
	if err := os.Remove(a); err != nil {
		t.Fatal(err)
	}
	write(b, "half.example 300 IN CNAME .\n"+strings.Repeat("x", 100_000)+"\n")
	second := NewEngine(Config{Enabled: true, Files: []string{a, b}})
	second.Start(first)
	same("after a reload", first, second)

	third := NewEngine(Config{Enabled: true, Files: []string{b, a}})
	third.Start(second)
	if r := third.QNAMEPolicy("both.example"); r == nil || r.Action != ActionPassThrough {
		t.Errorf("reversed order: rule = %+v, want b's passthru", r)
	}
	fourth := NewEngine(Config{Enabled: true, Files: []string{b, a}, Policies: map[string]int{a: 1, b: 2}})
	fourth.Start(third)
	if r := fourth.QNAMEPolicy("both.example"); r == nil || r.Action != ActionNXDOMAIN {
		t.Errorf("priorities: rule = %+v, want a's NXDOMAIN", r)
	}
	if r := fourth.ResponseIPPolicy([]net.IP{net.ParseIP("192.0.2.9")}); r == nil {
		t.Error("the response-IP rule is lost")
	}

	fresh := NewEngine(Config{Enabled: true, Files: []string{a, b}})
	fresh.Start(nil)
	if n := fresh.Stats().TotalRules; n != 0 {
		t.Errorf("%d rules of files that cannot be read are used", n)
	}
}
