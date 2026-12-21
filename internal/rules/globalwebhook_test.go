package rules

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"starpanel/internal/publish"
)

func TestGlobalWebhookSharedByRulesAndCredentialsVisible(t *testing.T) {
	var current atomic.Value
	current.Store(netip.MustParseAddrPort("198.51.100.10:32001"))
	server := mockMappingServer(t, &current)
	path := filepath.Join(t.TempDir(), "rules.json")
	manager, err := Open(t.Context(), Options{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.Close)

	var mu sync.Mutex
	got := map[string]publish.Webhook{}
	deliveries := make(chan publish.Update, 8)
	manager.sendWebhook = func(_ context.Context, webhook publish.Webhook, update publish.Update) error {
		mu.Lock()
		got[update.RuleName] = webhook
		mu.Unlock()
		deliveries <- update
		return nil
	}
	newRule := func(name string) Rule {
		return Rule{
			Name: name, Enabled: true, Protocol: "udp", Listen: "127.0.0.1:0", Target: "127.0.0.1:59001",
			STUNServers: []string{server}, Interval: 300, WebhookGlobal: true,
		}
	}
	if _, err := manager.Create(newRule("before-global")); err == nil || !strings.Contains(err.Error(), "尚未设置全局 Webhook") {
		t.Fatalf("rule using an empty global Webhook must be rejected, got %v", err)
	}

	token := "global-secret-token"
	view, err := manager.SetGlobalWebhook(GlobalWebhook{
		WebhookURL: "https://updates.example.com/api/batch?port=#{port}", WebhookMethod: "POST", WebhookTrigger: "mapped",
		WebhookBody: `{"name":"#{rule_name}","port":#{port}}`, WebhookBearerToken: &token, WebhookRetries: 3,
	})
	if err != nil {
		t.Fatal(err)
	}
	if data, _ := json.Marshal(view); !strings.Contains(string(data), token) || !view.WebhookBearerTokenSet {
		t.Fatalf("global Webhook view must show credentials with metadata: %s", data)
	}
	if data, _ := os.ReadFile(path + ".webhook.json"); !strings.Contains(string(data), token) {
		t.Fatal("global Webhook credentials were not persisted")
	}

	for _, name := range []string{"alpha", "beta"} {
		created, err := manager.Create(newRule(name))
		if err != nil {
			t.Fatal(err)
		}
		if created.Rule.WebhookURL != "" || !created.Rule.WebhookGlobal {
			t.Fatalf("rule must not store its own Webhook: %+v", created.Rule)
		}
		take(t, deliveries)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, name := range []string{"alpha", "beta"} {
		w := got[name]
		if w.BearerToken != token || w.Retries != 3 || w.Method != "POST" || !strings.HasPrefix(w.URL, "https://updates.example.com/") {
			t.Fatalf("%s delivered with %+v", name, w)
		}
	}
	saved, err := readRules(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range saved {
		if r.WebhookURL != "" || r.WebhookBearerToken != nil {
			t.Fatal("global Webhook must not be copied into the rules file")
		}
	}
}

func TestGlobalWebhookUpdateKeepsSecretsAndRepublishesUsers(t *testing.T) {
	var current atomic.Value
	current.Store(netip.MustParseAddrPort("198.51.100.10:32001"))
	server := mockMappingServer(t, &current)
	path := filepath.Join(t.TempDir(), "rules.json")
	manager, err := Open(t.Context(), Options{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.Close)
	deliveries := make(chan publish.Webhook, 8)
	manager.sendWebhook = func(_ context.Context, webhook publish.Webhook, _ publish.Update) error {
		deliveries <- webhook
		return nil
	}
	token := "kept-token"
	base := GlobalWebhook{WebhookURL: "https://updates.example.com/a", WebhookMethod: "POST", WebhookTrigger: "mapped", WebhookBearerToken: &token}
	if _, err := manager.SetGlobalWebhook(base); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Create(Rule{
		Name: "user", Enabled: true, Protocol: "udp", Listen: "127.0.0.1:0", Target: "127.0.0.1:59001",
		STUNServers: []string{server}, Interval: 300, WebhookGlobal: true,
	}); err != nil {
		t.Fatal(err)
	}
	take(t, deliveries)

	// 同一 URL、不带令牌的更新应沿用已保存的令牌，并让使用者以新模板重新投递。
	if _, err := manager.SetGlobalWebhook(GlobalWebhook{WebhookURL: "https://updates.example.com/a", WebhookMethod: "PUT", WebhookTrigger: "mapped"}); err != nil {
		t.Fatal(err)
	}
	if w := take(t, deliveries); w.Method != "PUT" || w.BearerToken != token {
		t.Fatalf("republished rule used %+v", w)
	}
	// 换 URL 时不应继承旧令牌。
	if _, err := manager.SetGlobalWebhook(GlobalWebhook{WebhookURL: "https://other.example.com/", WebhookMethod: "POST", WebhookTrigger: "mapped"}); err != nil {
		t.Fatal(err)
	}
	if w := take(t, deliveries); w.BearerToken != "" {
		t.Fatalf("token leaked to a different URL: %+v", w)
	}
	// 重新打开后仍可读取。
	manager.Close()
	reopened, err := Open(t.Context(), Options{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(reopened.Close)
	if v := reopened.GlobalWebhook(); v.WebhookURL != "https://other.example.com/" {
		t.Fatalf("global Webhook not persisted: %+v", v)
	}
}

func TestGlobalWebhookValidation(t *testing.T) {
	manager, err := Open(t.Context(), Options{Path: filepath.Join(t.TempDir(), "rules.json")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.Close)
	for name, g := range map[string]GlobalWebhook{
		"非法地址": {WebhookURL: "ftp://example.com/x"},
		"非法方法": {WebhookURL: "https://example.com/x", WebhookMethod: "TRACE"},
	} {
		if _, err := manager.SetGlobalWebhook(g); err == nil {
			t.Errorf("%s 应被拒绝", name)
		}
	}
	// 「验证后发送」需要规则自带公网探针：套用全局时按规则逐条检查。
	if _, err := manager.SetGlobalWebhook(GlobalWebhook{WebhookURL: "https://example.com/x", WebhookMethod: "POST", WebhookTrigger: "verified"}); err != nil {
		t.Fatal(err)
	}
	_, err = manager.Create(Rule{
		Name: "no-probe", Protocol: "udp", Listen: "127.0.0.1:0", Target: "127.0.0.1:59001", WebhookGlobal: true,
	})
	if err == nil || !strings.Contains(err.Error(), "公网探针") {
		t.Fatalf("verified trigger without probe must be rejected, got %v", err)
	}
	if _, err := manager.SetGlobalWebhook(GlobalWebhook{}); err != nil {
		t.Fatal(err)
	}
	if manager.GlobalWebhook().WebhookURL != "" {
		t.Fatal("empty URL must clear the global Webhook")
	}
}
