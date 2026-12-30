package util

import (
	"net"
	"testing"
)

func TestCIDRRepresentation(t *testing.T) {
	for _, s := range []string{"::/0", "::ffff:192.0.2.1/120", "192.0.2.1/24"} {
		c, err := ParseCIDR(s)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseCIDR(c.String()); err != nil {
			t.Error(err)
		}
		ip := net.ParseIP("192.0.2.1")
		if c.Contains(ip) != c.Contains(ip.To4()) {
			t.Errorf("%s depends on IPv4 byte width", s)
		}
	}
}
