package proxy

import (
	"net/netip"
	"testing"
)

func mkRoute(prefix string, hosts ...string) *route {
	return &route{prefix: prefix, site: Site{Name: prefix + hosts[0], Hosts: hosts, PathPrefix: prefix}}
}

func TestRouterMatching(t *testing.T) {
	exactRoot := mkRoute("/", "app.example.com")
	exactAPI := mkRoute("/api", "app.example.com")
	exactAPIv1 := mkRoute("/api/v1", "app.example.com")
	wildRoot := mkRoute("/", "*.example.com")
	wildAdmin := mkRoute("/admin", "*.example.com")
	r := newRouter([]*route{exactRoot, wildRoot, exactAPI, wildAdmin, exactAPIv1}, false)

	cases := []struct {
		host, path string
		want       *route
	}{
		{"app.example.com", "/", exactRoot},
		{"app.example.com", "/api", exactAPI},
		{"app.example.com", "/api/", exactAPI},
		{"app.example.com", "/api/v1/users", exactAPIv1},
		{"app.example.com", "/api/v10", exactAPI}, // 前缀按路径段匹配
		{"app.example.com", "/apix", exactRoot},
		{"app.example.com", "/admin", exactRoot}, // 精确主机优先于通配，即便通配前缀更长
		{"other.example.com", "/admin/x", wildAdmin},
		{"other.example.com", "/", wildRoot},
		{"a.b.example.com", "/", nil}, // 通配只匹配单层
		{"example.com", "/", nil},
		{"unknown.org", "/", nil},
	}
	for _, c := range cases {
		if got := r.match(c.host, c.path); got != c.want {
			t.Errorf("%s%s: got %v want %v", c.host, c.path, desc(got), desc(c.want))
		}
	}
}

func desc(r *route) string {
	if r == nil {
		return "<nil>"
	}
	return r.site.Name
}

func TestRouterFallsThroughToWildcardWhenExactPrefixMisses(t *testing.T) {
	exactAPI := mkRoute("/api", "app.example.com")
	wildRoot := mkRoute("/", "*.example.com")
	r := newRouter([]*route{exactAPI, wildRoot}, false)
	if got := r.match("app.example.com", "/other"); got != wildRoot {
		t.Fatalf("got %v", desc(got))
	}
}

func TestHostOnly(t *testing.T) {
	for in, want := range map[string]string{
		"App.Example.com:8443": "app.example.com",
		"app.example.com.":     "app.example.com",
		"[::1]:80":             "::1",
		"plain":                "plain",
	} {
		if got := hostOnly(in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
}

func TestCreateConflictDetection(t *testing.T) {
	e := newEnv(t, nil)
	first := e.addSite("http://127.0.0.1:9", func(s *Site) { s.Name = "first"; s.Hosts = []string{"a.example.com", "*.wild.example.com"} })
	mk := func(host, prefix string, enabled bool) Site {
		return Site{Name: "n", Enabled: enabled, Hosts: []string{host}, PathPrefix: prefix, Upstream: "http://127.0.0.1:9"}
	}
	if _, err := e.m.Create(mk("a.example.com", "/", true)); err == nil {
		t.Fatal("相同域名与前缀应冲突")
	}
	if _, err := e.m.Create(mk("*.wild.example.com", "", true)); err == nil {
		t.Fatal("相同通配应冲突")
	}
	if _, err := e.m.Create(mk("a.example.com", "/api/", true)); err != nil {
		t.Fatalf("不同前缀不应冲突: %v", err)
	}
	v, err := e.m.Create(mk("a.example.com", "/", false))
	if err != nil {
		t.Fatalf("停用站点不参与冲突: %v", err)
	}
	if _, err := e.m.SetEnabled(v.Site.ID, true); err == nil {
		t.Fatal("启用时应检测到冲突")
	}
	// 更新自身不算冲突。
	if _, err := e.m.Update(first.Site.ID, Site{Enabled: true, Hosts: []string{"a.example.com"}, Upstream: "http://127.0.0.1:9"}); err != nil {
		t.Fatal(err)
	}
}

func TestRouteAllowed(t *testing.T) {
	rt := &route{allow: parsePrefixes([]string{"10.0.0.0/8", "::1"}), deny: parsePrefixes([]string{"10.1.0.0/16"})}
	for ip, want := range map[string]bool{
		"10.0.0.5": true, "10.1.2.3": false, "192.168.0.1": false, "::1": true, "::ffff:10.0.0.5": true,
	} {
		if got := rt.allowed(netip.MustParseAddr(ip)); got != want {
			t.Errorf("%s: %v", ip, got)
		}
	}
	open := &route{deny: parsePrefixes([]string{"1.2.3.4"})}
	if !open.allowed(netip.MustParseAddr("8.8.8.8")) || open.allowed(netip.MustParseAddr("1.2.3.4")) {
		t.Fatal("仅 deny 时应放行其他地址")
	}
}

func TestClientIPIgnoresForwardedHeaders(t *testing.T) {
	if _, ok := clientIP("not-an-addr"); ok {
		t.Fatal("非法 RemoteAddr")
	}
	ip, ok := clientIP("[::ffff:1.2.3.4]:5")
	if !ok || ip.String() != "1.2.3.4" {
		t.Fatal(ip)
	}
}
