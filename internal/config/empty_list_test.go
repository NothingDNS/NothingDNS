package config

import "testing"

// A list whose entries are all commented out, as in config.example.yaml, was
// read as one empty entry. Turning the blocklist on in that file then kept the
// server from starting (F1024).
func TestCommentedOutListIsEmpty(t *testing.T) {
	for _, tt := range []struct {
		name, yaml string
		list       func(*Config) []string
	}{
		{"blocklist.files", "blocklist:\n  enabled: true\n  files:\n    # - x\n", func(c *Config) []string { return c.Blocklist.Files }},
		{"blocklist.urls", "blocklist:\n  enabled: true\n  urls:\n    # - x\n", func(c *Config) []string { return c.Blocklist.URLs }},
		{"rpz.files", "rpz:\n  enabled: true\n  files:\n    # - x\n", func(c *Config) []string { return c.RPZ.Files }},
		{"transfer.allow_list", "transfer:\n  allow_list:\n    # - x\n", func(c *Config) []string { return c.Transfer.AllowList }},
		{"transfer.also_notify", "transfer:\n  also_notify:\n    # - x\n", func(c *Config) []string { return c.Transfer.AlsoNotify }},
		{"cluster.seed_nodes", "cluster:\n  enabled: true\n  seed_nodes:\n    # - x\n", func(c *Config) []string { return c.Cluster.SeedNodes }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := UnmarshalYAML(tt.yaml)
			if err != nil {
				t.Fatal(err)
			}
			if got := tt.list(cfg); len(got) != 0 {
				t.Errorf("list = %q, want no entries", got)
			}
		})
	}

	// Controls: a list and a single value are read as before.
	cfg, err := UnmarshalYAML("blocklist:\n  files:\n    - a\n    - b\n  urls: https://example.com/x\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Blocklist.Files) != 2 || len(cfg.Blocklist.URLs) != 1 {
		t.Errorf("files = %q, urls = %q", cfg.Blocklist.Files, cfg.Blocklist.URLs)
	}

	// An empty allow_recursion must stay an error: taken as "not written" it
	// would let everyone recurse.
	cfg, err = UnmarshalYAML("allow_recursion:\n  # - 10.0.0.0/8\n")
	if err == nil && len(cfg.Validate()) == 0 {
		t.Error("an empty allow_recursion was accepted")
	}
}
