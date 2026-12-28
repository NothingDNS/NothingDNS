package metrics

import (
	"bytes"
	"strings"
	"testing"
)

// The value is read on every scrape, not copied when it changes (F1021).
func TestUnsavedZonesGauge(t *testing.T) {
	m := New(Config{Enabled: true})
	render := func() string {
		var b bytes.Buffer
		m.render(&b)
		return b.String()
	}
	if strings.Contains(render(), "nothingdns_zones_unsaved") {
		t.Error("without a source: EXPECTED no sample")
	}
	n := 0
	m.SetUnsavedZones(func() int { return n })
	for _, want := range []string{"nothingdns_zones_unsaved 0\n", "nothingdns_zones_unsaved 1\n"} {
		if !strings.Contains(render(), want) {
			t.Errorf("EXPECTED %q", want)
		}
		n++
	}
}
