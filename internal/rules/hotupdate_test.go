package rules

import (
	"context"
	"net/netip"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"starpanel/internal/publish"
)

// 只改名称、Webhook 或脚本时原地更新：监听端口不变（映射因此不变），并按新配置重新发送当前映射；
// 改转发目标等运行时字段仍会重建监听。
func TestHotUpdateKeepsListenerAndRepublishes(t *testing.T) {
	var current atomic.Value
	current.Store(netip.MustParseAddrPort("198.51.100.10:32001"))
	server := mockMappingServer(t, &current)
	manager, err := Open(t.Context(), Options{Path: filepath.Join(t.TempDir(), "rules.json")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.Close)
	deliveries := make(chan publish.Webhook, 8)
	manager.sendWebhook = func(_ context.Context, webhook publish.Webhook, _ publish.Update) error {
		deliveries <- webhook
		return nil
	}
	rule := Rule{
		Name: "hot", Enabled: true, Protocol: "udp", Listen: "127.0.0.1:0", Target: "127.0.0.1:59001",
		STUNServers: []string{server}, Interval: 300, WebhookURL: "https://updates.example.com/a?port=#{port}",
		WebhookMethod: "GET", WebhookTrigger: "mapped",
	}
	view, err := manager.Create(rule)
	if err != nil {
		t.Fatal(err)
	}
	take(t, deliveries)
	waitStatus(t, manager, func(s Status) bool { return s.Local != "" && s.WebhookState == "ok" })
	local := manager.List()[0].Status.Local

	rule.Name, rule.WebhookURL, rule.WebhookSuccess = "hot-renamed", "https://updates.example.com/b?port=#{port}", `"state":"success"`
	if _, err := manager.Update(view.Rule.ID, rule); err != nil {
		t.Fatal(err)
	}
	if w := take(t, deliveries); !strings.Contains(w.URL, "/b?") || w.SuccessContains != `"state":"success"` {
		t.Fatalf("hot update did not republish with the new webhook: %+v", w)
	}
	if got := manager.List()[0]; got.Status.Local != local || got.Rule.Name != "hot-renamed" {
		t.Fatalf("hot update rebuilt the listener or lost the new name: local %s -> %s, name %q", local, got.Status.Local, got.Rule.Name)
	}
	logs, _ := manager.Logs(view.Rule.ID)
	if !hasLog(logs, "监听与映射保持不变") {
		t.Fatal("hot update was not logged")
	}

	rule.Target = "127.0.0.1:59002"
	if _, err := manager.Update(view.Rule.ID, rule); err != nil {
		t.Fatal(err)
	}
	logs, _ = manager.Logs(view.Rule.ID)
	restarted := false
	for _, e := range logs {
		restarted = restarted || e.Message == "规则配置已更新"
	}
	if !restarted {
		t.Fatal("runtime change must restart the rule")
	}
	waitStatus(t, manager, func(s Status) bool { return s.Local != "" })
	if got := manager.List()[0].Rule.Target; got != "127.0.0.1:59002" {
		t.Fatalf("target not applied: %s", got)
	}
}

func hasLog(events []Event, text string) bool {
	for _, e := range events {
		if e.Message == text || strings.Contains(e.Message, text) {
			return true
		}
	}
	return false
}
