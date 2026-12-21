package rules

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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

// 回读校验：接收方返回成功但对外仍是旧内容（并发写入被覆盖等）时重新投递，
// 回读通过后记录 WebhookChecked；始终不一致则判定失败，且不把地址记为已送达。
func TestWebhookReadbackRedeliversUntilReceiverServesAddress(t *testing.T) {
	saved := webhookCheckDelays
	webhookCheckDelays = []time.Duration{0, 10 * time.Millisecond}
	t.Cleanup(func() { webhookCheckDelays = saved })

	mapped := netip.MustParseAddrPort("198.51.100.10:32001")
	var current atomic.Value
	current.Store(mapped)
	server := mockMappingServer(t, &current)
	manager, err := Open(t.Context(), Options{Path: filepath.Join(t.TempDir(), "rules.json")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.Close)
	var sends, checks atomic.Int32
	var staleChecks atomic.Int32 // 前几次回读返回旧内容
	staleChecks.Store(3)
	manager.sendWebhook = func(context.Context, publish.Webhook, publish.Update) error {
		sends.Add(1)
		return nil
	}
	manager.checkWebhook = func(_ context.Context, webhook publish.Webhook, update publish.Update) (publish.CheckResult, error) {
		checks.Add(1)
		if webhook.CheckURL != "https://go.example.com/home" || webhook.CheckContains != ":#{port}" {
			t.Errorf("unexpected check config %+v", webhook)
		}
		if staleChecks.Add(-1) >= 0 {
			return publish.CheckResult{}, errors.New("接收方仍未生效")
		}
		return publish.CheckResult{OK: true, Expected: ":32001"}, nil
	}
	view, err := manager.Create(Rule{
		Name: "readback", Enabled: true, Protocol: "udp", Listen: "127.0.0.1:0", Target: "127.0.0.1:59001",
		STUNServers: []string{server}, Interval: 300, WebhookURL: "https://updates.example.com/?port=#{port}",
		WebhookMethod: "GET", WebhookTrigger: "mapped",
		WebhookCheckURL: "https://go.example.com/home", WebhookCheckContains: ":#{port}",
	})
	if err != nil {
		t.Fatal(err)
	}
	waitStatus(t, manager, func(s Status) bool {
		return s.WebhookState == "ok" && s.WebhookChecked == mapped.String() && s.WebhookSent == mapped.String()
	})
	// 每轮回读 2 次：第 1 轮 2 次都旧 → 重发；第 2 轮第 1 次旧、第 2 次通过。
	if sends.Load() != 2 || checks.Load() != 4 {
		t.Fatalf("sends=%d checks=%d, want 2 and 4", sends.Load(), checks.Load())
	}

	// 始终不一致：用完 3 轮后失败，已送达地址不更新为新地址。
	staleChecks.Store(1 << 20)
	sends.Store(0)
	next := netip.MustParseAddrPort("198.51.100.10:32002")
	current.Store(next)
	if err := manager.Check(view.Rule.ID); err != nil {
		t.Fatal(err)
	}
	waitStatus(t, manager, func(s Status) bool {
		return s.Mapped == next.String() && s.WebhookState == "failed" && strings.Contains(s.WebhookError, "回读校验未通过") &&
			s.WebhookSent == mapped.String()
	})
	if sends.Load() != webhookCheckRounds {
		t.Fatalf("sends=%d, want %d rounds", sends.Load(), webhookCheckRounds)
	}
}
