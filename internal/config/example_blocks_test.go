package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// uncommentBlock removes the "# " in front of the block whose first line
// starts with anchor, as someone would who wants to use it.
func uncommentBlock(t *testing.T, text, anchor string) string {
	t.Helper()
	indent := func(s string) int { return len(s) - len(strings.TrimLeft(s, " ")) }
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		prefix := line[:indent(line)]
		body, ok := strings.CutPrefix(line[len(prefix):], "# ")
		if !ok || !strings.HasPrefix(strings.TrimSpace(body), anchor) {
			continue
		}
		depth := indent(body)
		for j := i; j < len(lines); j++ {
			body, ok := strings.CutPrefix(lines[j], prefix+"#")
			if !ok {
				break
			}
			body = strings.TrimPrefix(body, " ")
			content := strings.TrimSpace(body)
			sibling := strings.HasPrefix(anchor, "- ") && strings.HasPrefix(content, "- ")
			if j > i && content != "" && (indent(body) < depth || indent(body) == depth && !sibling) {
				break
			}
			lines[j] = prefix + body
		}
		return strings.Join(lines, "\n")
	}
	t.Fatalf("config.example.yaml has no commented block %q", anchor)
	return ""
}

// Every commented block of config.example.yaml must work when its "#" are
// removed. acl, transfer.allow_list and slave_zones ended in parse errors,
// server.quic lacked its certificate, and upstream.quic is not a setting at
// all, so queries believed to be encrypted were not (F1025).
func TestExampleConfigBlocksCanBeUncommented(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	example := strings.ReplaceAll(string(data), "\r\n", "\n")

	for _, anchor := range []string{
		"tls:", "xot:", "quic:", "allowed_origins:", "peers:", "rpc:", "storage:", "anycast_groups:",
		"- private_key:", "- name: deny-test-net", "- name: blacklist", "- name: internal", "- name: external",
		"- domain:", "- 192.0.2.2/32", "tsig_keys:", "also_notify:", "mdns:", "dso:", "- zone_name:",
	} {
		t.Run(anchor, func(t *testing.T) {
			text := uncommentBlock(t, example, anchor)
			var cfg *Config
			var err error
			out := captureWarnings(t, func() {
				if cfg, err = UnmarshalYAML(text); err == nil {
					warnUnknownNestedKeys(parseConfigNode(t, text), reflect.TypeOf(Config{}))
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out, "unknown key") {
				t.Error(out)
			}
			for _, problem := range cfg.Validate() {
				if strings.Contains(problem, "required") {
					t.Error(problem)
				}
			}
		})
	}
	if strings.Contains(example, "HTTP/3 (DoQ) upstream") {
		t.Error("the example offers upstream.quic, which does not exist")
	}
}
