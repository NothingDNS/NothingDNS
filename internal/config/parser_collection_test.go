package config

import "testing"

func TestCollectionBoundaries(t *testing.T) {
	for _, tc := range []struct{ source, key, want string }{
		{"a: x", "a", "x"},
		{"a:\n  x", "a", "x"},
		{"  a: x", "a", "x"},
		{"a:\n-\nb: y", "b", "y"},
		{"a: [x,\n  y]\nb: z", "b", "z"},
	} {
		doc, err := NewParser(tc.source).Parse()
		if err != nil {
			t.Errorf("%q: %v", tc.source, err)
			continue
		}
		if got := doc.Children[0].GetString(tc.key); got != tc.want {
			t.Errorf("%q: %s = %q", tc.source, tc.key, got)
		}
	}
}
func TestMappingCollectionShapes(t *testing.T) {
	for _, input := range []string{"a:\n  b:", "a:\n  -\n    42", "a:\n  - - x\n    - y", "a: [x: 1, y: 2]"} {
		n, err := NewParser(input).ParseMapping()
		if err != nil || n.Get("a") == nil {
			t.Errorf("%q: %v", input, err)
		}
	}
}
