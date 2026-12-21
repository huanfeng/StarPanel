package rules

import "testing"

func TestWebhookTriggerDefaultsFollowProbe(t *testing.T) {
	base := Rule{Mode: "stun", Protocol: "udp", WebhookURL: "https://example.com/hook", WebhookMethod: "POST"}
	noProbe := base
	if err := noProbe.normalizeWebhook(); err != nil || noProbe.WebhookTrigger != "mapped" {
		t.Fatalf("rule without probe should default to mapped, got %q %v", noProbe.WebhookTrigger, err)
	}
	withProbe := base
	withProbe.VerifyURL = "https://probe.example.com/"
	if err := withProbe.normalizeWebhook(); err != nil || withProbe.WebhookTrigger != "verified" {
		t.Fatalf("rule with probe should default to verified, got %q %v", withProbe.WebhookTrigger, err)
	}
	// TCP 不填公开 HTTPS 域名也能按公网验证发送（纯 TCP 握手验证）；默认事件 JSON 仍要求域名。
	tcp := withProbe
	tcp.Protocol, tcp.WebhookTrigger = "tcp", "verified"
	if err := tcp.normalizeWebhook(); err != nil {
		t.Fatalf("custom TCP webhook verified by handshake should be allowed: %v", err)
	}
	legacy := Rule{Mode: "stun", Protocol: "tcp", WebhookURL: "https://example.com/hook", VerifyURL: "https://probe.example.com/"}
	if err := legacy.normalizeWebhook(); err == nil {
		t.Fatal("default event JSON over TCP still needs a public HTTPS host")
	}
}

func TestMaxConnectionsValidation(t *testing.T) {
	base := Rule{Name: "r", Mode: "forward", Protocol: "tcp", Listen: "127.0.0.1:1000", Target: "127.0.0.1:2000"}
	for value, ok := range map[int]bool{0: true, 1: true, 4096: true, -1: false, 4097: false} {
		r := base
		r.MaxConnections = value
		if err := r.normalize(); (err == nil) != ok {
			t.Errorf("max_connections=%d: err=%v", value, err)
		}
	}
	r := base
	r.MaxConnections = DefaultMaxConnections
	if err := r.normalize(); err != nil || r.MaxConnections != 0 || r.maxConnections() != DefaultMaxConnections {
		t.Fatalf("default value should be stored as 0: %d %v", r.MaxConnections, err)
	}
}

func TestBindOnlyRules(t *testing.T) {
	base := Rule{Name: "r", Mode: "stun", Listen: "192.168.1.10:41000"}
	cases := []struct {
		name string
		edit func(*Rule)
		ok   bool
	}{
		{"UDP 只打洞", func(r *Rule) { r.Protocol = "udp"; r.BindOnly = true }, true},
		{"TCP 只打洞", func(r *Rule) { r.Protocol = "tcp"; r.BindOnly = true }, true},
		{"随机端口不允许", func(r *Rule) { r.Protocol = "udp"; r.BindOnly = true; r.Listen = "192.168.1.10:0" }, false},
		{"UPnP 指向局域网目标", func(r *Rule) { r.Protocol = "udp"; r.BindOnly = true; r.UPnP = true; r.Target = "192.168.1.20:6881" }, true},
		{"UPnP 目标不能是域名", func(r *Rule) { r.Protocol = "tcp"; r.BindOnly = true; r.UPnP = true; r.Target = "nas.lan:80" }, false},
		{"UPnP 目标不能是公网", func(r *Rule) { r.Protocol = "tcp"; r.BindOnly = true; r.UPnP = true; r.Target = "8.8.8.8:80" }, false},
		{"UPnP 网关须局域网", func(r *Rule) { r.Protocol = "tcp"; r.Target = "127.0.0.1:80"; r.UPnP = true; r.UPnPGateway = "8.8.8.8" }, false},
	}
	for _, c := range cases {
		r := base
		c.edit(&r)
		if err := r.normalize(); (err == nil) != c.ok {
			t.Errorf("%s: err=%v", c.name, err)
		}
	}
}
