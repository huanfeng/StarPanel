package rules

import (
	"net/netip"
	"testing"
)

func TestIPVersionValidation(t *testing.T) {
	base := Rule{Name: "r", Mode: "forward", Protocol: "tcp", Target: "192.168.1.10:80"}
	for _, tc := range []struct {
		name       string
		change     func(*Rule)
		ok         bool
		wantListen string
	}{
		{"ipv4 default", func(r *Rule) {}, true, "0.0.0.0:0"},
		{"ipv4 explicit is stored empty", func(r *Rule) { r.IPVersion = "IPv4" }, true, "0.0.0.0:0"},
		{"ipv6 auto listens on all", func(r *Rule) { r.IPVersion = IPv6 }, true, "[::]:0"},
		{"ipv6 literal", func(r *Rule) { r.IPVersion = IPv6; r.Listen = "[2001:db8::10]:8443" }, true, "[2001:db8::10]:8443"},
		{"ipv6 rejects ipv4 listen", func(r *Rule) { r.IPVersion = IPv6; r.Listen = "192.168.1.5:80" }, false, ""},
		{"ipv6 target may be ipv6", func(r *Rule) { r.IPVersion = IPv6; r.Target = "[2001:db8::20]:80" }, true, "[::]:0"},
		{"dual port only", func(r *Rule) { r.IPVersion = DualStack; r.Listen = "[::]:8080" }, true, "[::]:8080"},
		{"dual rejects concrete address", func(r *Rule) { r.IPVersion = DualStack; r.Listen = "[2001:db8::10]:80" }, false, ""},
		{"dual rejects interface", func(r *Rule) { r.IPVersion = DualStack; r.Interface = "eth0" }, false, ""},
		{"stun stays ipv4", func(r *Rule) { r.IPVersion = IPv6; r.Mode = "stun" }, false, ""},
		{"firewall auto needs ipv4", func(r *Rule) { r.IPVersion = IPv6; r.FirewallAuto = true }, false, ""},
		{"ipv4 rejects ipv6 listen", func(r *Rule) { r.Listen = "[::1]:80" }, false, ""},
		{"unknown version", func(r *Rule) { r.IPVersion = "ipx" }, false, ""},
	} {
		r := base
		tc.change(&r)
		err := r.normalize()
		if (err == nil) != tc.ok {
			t.Errorf("%s: err=%v", tc.name, err)
			continue
		}
		if tc.ok && r.Listen != tc.wantListen {
			t.Errorf("%s: listen=%q, want %q", tc.name, r.Listen, tc.wantListen)
		}
		if tc.name == "ipv4 explicit is stored empty" && r.IPVersion != "" {
			t.Errorf("ipv4 stored as %q", r.IPVersion)
		}
	}
}

func TestListenEndpointPicksAddressFamily(t *testing.T) {
	m := &Manager{interfaces: func() []Interface {
		return []Interface{{"eth0", []string{"192.168.1.5", "2001:db8::5"}}}
	}}
	for _, tc := range []struct {
		rule Rule
		want string
	}{
		{Rule{Listen: "[::]:80", IPVersion: IPv6}, "[::]:80"},
		{Rule{Listen: "[::]:80", IPVersion: DualStack}, "[::]:80"},
		{Rule{Listen: "[::]:80", IPVersion: IPv6, Interface: "eth0"}, "[2001:db8::5]:80"},
		{Rule{Listen: "0.0.0.0:80", Interface: "eth0"}, "192.168.1.5:80"},
	} {
		got, _, err := m.listenEndpoint(tc.rule)
		if err != nil || got != netip.MustParseAddrPort(tc.want) {
			t.Errorf("%+v: got %v %v, want %s", tc.rule, got, err, tc.want)
		}
	}
	m.interfaces = func() []Interface { return []Interface{{"eth0", []string{"192.168.1.5"}}} }
	if _, _, err := m.listenEndpoint(Rule{Listen: "[::]:80", IPVersion: IPv6, Interface: "eth0"}); err == nil {
		t.Fatal("IPv6 rule picked an IPv4-only interface")
	}
}
