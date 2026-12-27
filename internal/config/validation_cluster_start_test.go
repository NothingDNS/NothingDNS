package config

import (
	"strings"
	"testing"
)

// -validate-config accepted clusters that the server refuses to start (F990).
func TestValidateClusterLikeStart(t *testing.T) {
	const key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const peers = "  peers:\n    - node_id: b\n      addr: 192.0.2.2:7946\n"
	const seeds = "  seed_nodes: [\"192.0.2.2:7946\"]\n"
	for _, c := range []struct{ name, cluster, want string }{
		{"raft (control)", "  consensus_mode: raft\n  encryption_key: " + key + "\n" + peers, ""},
		{"swim (control)", "  consensus_mode: swim\n  encryption_key: " + key + "\n" + seeds, ""},
		{"swim, single node (control)", "  consensus_mode: swim\n  allow_insecure: true\n", ""},
		{"swim without key", "  consensus_mode: swim\n", "encryption_key is required"},
		{"raft, insecure (control)", "  allow_insecure: true\n" + peers, ""},
		{"default mode without peers", "  encryption_key: " + key + "\n", "requires peers"},
		{"raft without key", "  consensus_mode: raft\n" + peers, "encryption_key is required"},
		{"swim seeds without key", "  consensus_mode: swim\n" + seeds, "encryption_key is required"},
		{"unknown mode", "  consensus_mode: Raft\n  encryption_key: " + key + "\n" + peers, ""}, // runs as swim, with a warning (F1019)
	} {
		cfg, err := UnmarshalYAML("cluster:\n  enabled: true\n" + c.cluster)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		got := strings.Join(cfg.validateCluster(), "; ")
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s\n EXPECTED %q\n ACTUAL   %q", c.name, c.want, got)
		}
	}
}
