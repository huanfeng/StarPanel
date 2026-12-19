package ddns

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func fakeFetch(answers map[string]string) func(context.Context, string, string) (string, error) {
	return func(_ context.Context, url, _ string) (string, error) {
		if v, ok := answers[url]; ok {
			if v == "ERR" {
				return "", errors.New("boom")
			}
			return v, nil
		}
		return "", errors.New("unknown url")
	}
}

func TestUsableIP(t *testing.T) {
	good := map[string]string{"203.0.113.5": "ipv4", "2001:db8::1": "ipv6", "2606:4700::1": "ipv6"}
	for ip, version := range good {
		if !usableIP(netip.MustParseAddr(ip), version) {
			t.Errorf("%s should be usable as %s", ip, version)
		}
	}
	bad := map[string]string{
		"10.0.0.1": "ipv4", "192.168.1.1": "ipv4", "172.16.0.1": "ipv4", "127.0.0.1": "ipv4",
		"169.254.1.1": "ipv4", "100.64.1.1": "ipv4", "0.0.0.0": "ipv4", "224.0.0.1": "ipv4",
		"fe80::1": "ipv6", "fd00::1": "ipv6", "::1": "ipv6", "::": "ipv6", "ff02::1": "ipv6",
		"203.0.113.5": "ipv6", "2001:db8::1": "ipv4",
	}
	for ip, version := range bad {
		if usableIP(netip.MustParseAddr(ip), version) {
			t.Errorf("%s should not be usable as %s", ip, version)
		}
	}
}

func TestHTTPTakesFirstValidAnswerInOrder(t *testing.T) {
	cases := []struct {
		name     string
		answers  map[string]string
		want     string
		failures []string
	}{
		{"第一个成功即采用，不再查询后面", map[string]string{"a": "203.0.113.1\n", "b": "203.0.113.2"}, "203.0.113.1", nil},
		{"不比较各家结果", map[string]string{"a": "203.0.113.1", "b": "203.0.113.2", "c": "203.0.113.3"}, "203.0.113.1", nil},
		{"失败后用下一个", map[string]string{"a": "ERR", "b": "203.0.113.2"}, "203.0.113.2", []string{"a"}},
		{"格式变化与私网地址跳过", map[string]string{"a": "<html>ip</html>", "b": "10.0.0.1", "c": "203.0.113.3"}, "203.0.113.3", []string{"a", "b"}},
		{"全部失败", map[string]string{"a": "ERR", "b": "ERR", "c": "ERR"}, "", []string{"a", "b", "c"}},
	}
	for _, c := range cases {
		var asked []string
		fetch := fakeFetch(c.answers)
		r := sourceResolver{fetch: func(ctx context.Context, url, version string) (string, error) {
			asked = append(asked, url)
			return fetch(ctx, url, version)
		}}
		got, err := r.resolve(t.Context(), Source{Type: "http", HTTPURLs: []string{"a", "b", "c"}}, "ipv4")
		var failed []string
		for _, f := range got.Failures {
			failed = append(failed, f.URL)
		}
		if !slices.Equal(failed, c.failures) {
			t.Errorf("%s: failures %v, want %v", c.name, failed, c.failures)
		}
		if c.want == "" {
			if err == nil {
				t.Errorf("%s: expected error, got %s", c.name, got.Addr)
			}
			continue
		}
		if err != nil || got.Addr.String() != c.want {
			t.Errorf("%s: got %v %v", c.name, got.Addr, err)
		}
		if len(asked) != len(c.failures)+1 || got.Used != asked[len(asked)-1] {
			t.Errorf("%s: asked %v, used %q", c.name, asked, got.Used)
		}
	}
}

func TestHTTPFamilyFilteringAndDefaults(t *testing.T) {
	var asked []string
	r := sourceResolver{fetch: func(_ context.Context, url, version string) (string, error) {
		asked = append(asked, version+" "+url)
		return "2001:db8::7", nil
	}}
	if _, err := r.resolve(t.Context(), Source{Type: "http"}, "ipv4"); err == nil {
		t.Fatal("IPv6 answer accepted for IPv4")
	}
	if len(asked) != len(defaultIPv4URLs) || asked[0] != "ipv4 "+defaultIPv4URLs[0] {
		t.Fatalf("IPv4 defaults not used in order: %v", asked)
	}
	asked = nil
	got, err := r.resolve(t.Context(), Source{Type: "http"}, "ipv6")
	if err != nil || got.Addr.String() != "2001:db8::7" || asked[0] != "ipv6 "+defaultIPv6URLs[0] {
		t.Fatalf("got %v %v asked %v", got.Addr, err, asked)
	}
	// IPv4 映射的 IPv6 文本按 IPv4 处理。
	r.fetch = fakeFetch(map[string]string{"a": "::ffff:203.0.113.9"})
	got, err = r.resolve(t.Context(), Source{Type: "http", HTTPURLs: []string{"a"}}, "ipv4")
	if err != nil || got.Addr.String() != "203.0.113.9" {
		t.Fatalf("got %v %v", got.Addr, err)
	}
	// 返回的是副本，调用方修改不影响内置列表。
	list := DefaultHTTPURLs("ipv4")
	list[0] = "x"
	if defaultIPv4URLs[0] == "x" {
		t.Fatal("DefaultHTTPURLs must return a copy")
	}
}

func TestInterfaceSource(t *testing.T) {
	r := sourceResolver{interfaces: func() []NetInterface {
		return []NetInterface{
			{Name: "eth0", Addresses: []string{"192.168.1.2/24", "fe80::1", "fd00::5", "203.0.113.8/24", "2001:db8::2/64"}},
			{Name: "lo", Addresses: []string{"127.0.0.1"}},
		}
	}}
	if got, err := r.resolve(t.Context(), Source{Type: "interface", Interface: "eth0"}, "ipv4"); err != nil || got.Addr.String() != "203.0.113.8" {
		t.Fatalf("v4 %v %v", got, err)
	}
	if got, err := r.resolve(t.Context(), Source{Type: "interface", Interface: "eth0"}, "ipv6"); err != nil || got.Addr.String() != "2001:db8::2" {
		t.Fatalf("v6 %v %v", got, err)
	}
	if _, err := r.resolve(t.Context(), Source{Type: "interface", Interface: "lo"}, "ipv4"); err == nil {
		t.Fatal("loopback accepted")
	}
	if _, err := r.resolve(t.Context(), Source{Type: "interface", Interface: "nope"}, "ipv4"); err == nil {
		t.Fatal("missing interface accepted")
	}
}

func TestRuleSourceRequiresVerification(t *testing.T) {
	rules := []RuleEndpoint{
		{ID: "ok", Name: "ok", Address: "203.0.113.4:40000", Verified: true},
		{ID: "unverified", Name: "待验证", Address: "203.0.113.5:40000", Probed: true},
		{ID: "unprobed", Name: "无探针", Address: "203.0.113.6:40000"},
		{ID: "private", Name: "p", Address: "10.0.0.1:1", Verified: true},
		{ID: "empty", Name: "e", Verified: true},
	}
	r := sourceResolver{rules: func() []RuleEndpoint { return rules }}
	if got, err := r.resolve(t.Context(), Source{Type: "rule", RuleID: "ok"}, "ipv4"); err != nil || got.Addr.String() != "203.0.113.4" {
		t.Fatalf("got %v %v", got, err)
	}
	if _, err := r.resolve(t.Context(), Source{Type: "rule", RuleID: "unverified"}, "ipv4"); err == nil || !strings.Contains(err.Error(), "验证") {
		t.Fatalf("unverified rule: %v", err)
	}
	// 未配探针的规则与 Lucky 一样直接采用 STUN 映射。
	if got, err := r.resolve(t.Context(), Source{Type: "rule", RuleID: "unprobed"}, "ipv4"); err != nil || got.Addr.String() != "203.0.113.6" {
		t.Fatalf("unprobed rule: %v %v", got, err)
	}
	for _, id := range []string{"private", "empty", "missing"} {
		if _, err := r.resolve(t.Context(), Source{Type: "rule", RuleID: id}, "ipv4"); err == nil {
			t.Errorf("%s accepted", id)
		}
	}
	if _, err := r.resolve(t.Context(), Source{Type: "rule", RuleID: "ok"}, "ipv6"); err == nil {
		t.Fatal("IPv6 from rule accepted")
	}
}
