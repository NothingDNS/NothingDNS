package config

import "testing"

func TestPlainScalarBoundaries(t *testing.T) {
	for _, value := range []string{"123 Main", "1e2e3", "1e2.3", "a\u00a0"} {
		n, err := NewParser("name: " + value).ParseMapping()
		if err != nil || n.GetString("name") != value {
			t.Errorf("plain scalar %q did not round-trip: %v", value, err)
		}
	}
}

func TestGeoDNSNorwayKey(t *testing.T) {
	cfg, err := UnmarshalYAML("geodns:\n  rules:\n    - domain: www.example.com\n      records:\n        NO: 192.0.2.1\n")
	if err != nil || len(cfg.GeoDNS.Rules) != 1 || cfg.GeoDNS.Rules[0].Records["NO"] != "192.0.2.1" {
		t.Fatalf("NO must remain a region key: %v", err)
	}
}

func TestNodeBoolMatchesLoader(t *testing.T) {
	n, err := NewParser("first: 1\nsecond: 'YES'\nthird: no").ParseMapping()
	if err != nil || !n.GetBool("first") || !n.GetBool("second") || n.GetBool("third") {
		t.Fatalf("boolean aliases differ from config loader: %v", err)
	}
}

func TestBareCRTokenPosition(t *testing.T) {
	for _, tok := range NewTokenizer("a: x\rb: y").TokenizeAll() {
		if tok.Value == "b" && (tok.Line != 2 || tok.Col != 1) {
			t.Fatalf("second key at %d:%d", tok.Line, tok.Col)
		}
	}
}
