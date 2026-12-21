package rules

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRuleLogsSurviveRuleEditAndRestartAndStayBounded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	manager, err := Open(t.Context(), Options{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	rule := Rule{Name: "example", Protocol: "udp", Listen: "127.0.0.1:0", Target: "127.0.0.1:5080"}
	view, err := manager.Create(rule)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 2*maxRuleEvents + 11 {
		manager.logs.append(view.Rule.ID, "info", "probe", fmt.Sprintf("sample %d", i))
	}
	rule.Target = "127.0.0.1:5081" // 改转发目标会重建监听
	if _, err := manager.Update(view.Rule.ID, rule); err != nil {
		t.Fatal(err)
	}
	before, err := manager.Logs(view.Rule.ID)
	if err != nil || len(before) != maxRuleEvents || before[len(before)-1].Message != "规则配置已更新" {
		t.Fatalf("unexpected logs after edit: %v, %v", len(before), err)
	}
	manager.Close()
	manager, err = Open(t.Context(), Options{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	after, err := manager.Logs(view.Rule.ID)
	if err != nil || !slices.Equal(before, after) {
		t.Fatalf("log entries changed after restart")
	}
	logFile := manager.logs.path(view.Rule.ID)
	if err := manager.Delete(view.Rule.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(logFile); !os.IsNotExist(err) {
		t.Fatalf("deleted rule left log file: %v", err)
	}
}

func TestRuleLogRecordsHealthyPeriodicCheckAndWebhookRetry(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer dummy-test-token" {
			t.Error("test Webhook did not send its configured credential")
		}
		if requests.Add(1) == 1 {
			http.Error(w, "sensitive fixture error text", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("accepted"))
	}))
	t.Cleanup(server.Close)
	transport := http.DefaultTransport
	http.DefaultTransport = server.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = transport })
	var mapped atomic.Value
	mapped.Store(netip.MustParseAddrPort("198.51.100.1:30001"))
	stun := mockMappingServer(t, &mapped)
	manager, err := Open(t.Context(), Options{Path: filepath.Join(t.TempDir(), "rules.json")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.Close)
	token := "dummy-test-token"
	view, err := manager.Create(Rule{
		Name: "logged", Enabled: true, Protocol: "udp", Listen: "127.0.0.1:0", Target: "127.0.0.1:5080",
		STUNServers: []string{stun}, Interval: 5, WebhookURL: server.URL + "/private?secret=fixture",
		WebhookMethod: "POST", WebhookBody: "sensitive fixture input", WebhookTrigger: "mapped", WebhookBearerToken: &token,
		WebhookRetries: 1, WebhookRetrySeconds: 1, WebhookSuccess: "accepted",
	})
	if err != nil {
		t.Fatal(err)
	}
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	timeout := time.After(7 * time.Second)
	id := view.Rule.ID
	for {
		records, err := manager.Logs(id)
		if err != nil {
			t.Fatal(err)
		}
		var journal strings.Builder
		for _, event := range records {
			journal.WriteString(event.Message)
			journal.WriteByte('\n')
		}
		text := journal.String()
		if strings.Contains(text, "定时检测正常") {
			for _, marker := range []string{"开始尝试 STUN", "获取公网映射", "HTTP 503", "1s 后重试", "第 2/2 次", "HTTP 200", "响应关键字匹配"} {
				if !strings.Contains(text, marker) {
					t.Errorf("log missing %q:\n%s", marker, text)
				}
			}
			for _, secret := range []string{token, "sensitive fixture", "/private", "secret=fixture"} {
				if strings.Contains(text, secret) {
					t.Error("log contains a Webhook secret")
				}
			}
			return
		}
		select {
		case <-ticker.C:
		case <-timeout:
			t.Fatalf("periodic status was not logged: %s", text)
		}
	}
}
