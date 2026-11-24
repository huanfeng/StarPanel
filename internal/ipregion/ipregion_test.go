package ipregion

import (
	"net/netip"
	"testing"
)

func TestLookupBundledDatabase(t *testing.T) {
	for _, test := range []struct{ address, country string }{
		{"223.5.5.5", "CN"},
		{"240c::6666", "CN"},
		{"8.8.8.8", "US"},
		{"2606:4700:4700::1111", "US"},
		{"::ffff:8.8.8.8", "US"},
		{"192.168.0.1", ""},
		{"100.64.0.1", ""},
		{"192.0.2.1", ""},
		{"2001:db8::1", ""},
		{"::1", ""},
	} {
		if got := Lookup(netip.MustParseAddr(test.address)); got != test.country {
			t.Errorf("Lookup(%s) = %q, want %q", test.address, got, test.country)
		}
	}
}
