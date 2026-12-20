package rules

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"testing"

	"starpanel/internal/publish"
)

// Webhook 的结构化状态：成功记录送达的地址，失败记录原因；映射变化后仍保留上次送达的地址，
// 界面据此提示「外部仍是旧地址」。
func TestWebhookStateTracksDeliveredAddress(t *testing.T) {
	first := netip.MustParseAddrPort("198.51.100.10:32001")
	second := netip.MustParseAddrPort("198.51.100.10:32002")
	var current atomic.Value
	current.Store(first)
	server := mockMappingServer(t, &current)
	manager, err := Open(t.Context(), Options{Path: filepath.Join(t.TempDir(), "rules.json")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.Close)
	var fail atomic.Bool
	manager.sendWebhook = func(ctx context.Context, webhook publish.Webhook, update publish.Update) error {
		if fail.Load() {
			return errors.New("upstream 502")
		}
		return nil
	}
	view, err := manager.Create(Rule{
		Name: "state", Enabled: true, Protocol: "udp", Listen: "127.0.0.1:0", Target: "127.0.0.1:59001",
		STUNServers: []string{server}, Interval: 300, WebhookURL: "https://updates.example.com/?port=#{port}",
		WebhookMethod: "GET", WebhookTrigger: "mapped",
	})
	if err != nil {
		t.Fatal(err)
	}
	waitStatus(t, manager, func(s Status) bool {
		return s.WebhookState == "ok" && s.WebhookSent == first.String() && !s.WebhookSentAt.IsZero()
	})
	fail.Store(true)
	current.Store(second)
	if err := manager.Check(view.Rule.ID); err != nil {
		t.Fatal(err)
	}
	waitStatus(t, manager, func(s Status) bool {
		return s.Mapped == second.String() && s.WebhookState == "failed" && s.WebhookError == "upstream 502" &&
			s.WebhookSent == first.String() // 外部仍是旧地址
	})
}
