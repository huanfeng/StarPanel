package rules

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"easypanel/internal/publish"
)

func TestWebhookCredentialsAreWriteOnlyAndPreservedOnUnchangedURL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	manager, err := Open(t.Context(), Options{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.Close)

	token := "test-secret-token"
	headers := map[string]string{"x-webhook-key": "test-secret-header"}
	rule := Rule{
		Name: "webhook", Protocol: "udp", Listen: "127.0.0.1:0", Target: "127.0.0.1:59001",
		STUNServers: []string{"127.0.0.1:59099"}, WebhookURL: "https://updates.example.com/?port=#{port}",
		WebhookMethod: "POST", WebhookTrigger: "mapped", WebhookBearerToken: &token, WebhookHeaders: &headers,
	}
	view, err := manager.Create(rule)
	if err != nil {
		t.Fatal(err)
	}
	assertRedacted := func(view View) {
		t.Helper()
		data, err := json.Marshal(view)
		if err != nil {
			t.Fatal(err)
		}
		if view.Rule.WebhookBearerToken != nil || view.Rule.WebhookHeaders != nil ||
			strings.Contains(string(data), "test-secret") || !view.Rule.WebhookBearerTokenSet ||
			len(view.Rule.WebhookHeaderNames) != 1 || view.Rule.WebhookHeaderNames[0] != "X-Webhook-Key" {
			t.Fatal("public rule contains credentials or lacks metadata")
		}
	}
	assertRedacted(view)
	assertRedacted(manager.List()[0])

	id := view.Rule.ID
	assertSaved := func(wantToken, wantHeader string) {
		t.Helper()
		loaded, err := readRules(path)
		if err != nil {
			t.Fatal(err)
		}
		got := loaded[0].customWebhook()
		if got.BearerToken != wantToken || got.Headers["X-Webhook-Key"] != wantHeader {
			t.Fatal("unexpected retained Webhook credentials")
		}
	}
	assertSaved(token, headers["x-webhook-key"])

	rule.Name, rule.WebhookBearerToken, rule.WebhookHeaders = "renamed", nil, nil
	view, err = manager.Update(id, rule)
	if err != nil {
		t.Fatal(err)
	}
	assertRedacted(view)
	view, err = manager.SetEnabled(id, true)
	if err != nil {
		t.Fatal(err)
	}
	assertRedacted(view)
	assertSaved(token, headers["x-webhook-key"])

	if _, err = manager.SetEnabled(id, false); err != nil {
		t.Fatal(err)
	}
	noHeaders := map[string]string{}
	rule.WebhookHeaders = &noHeaders
	if _, err := manager.Update(id, rule); err != nil {
		t.Fatal(err)
	}
	assertSaved(token, "")

	rule.WebhookURL = "https://other.example.com/?ip=#{ip}"
	view, err = manager.Update(id, rule)
	if err != nil {
		t.Fatal(err)
	}
	if view.Rule.WebhookBearerTokenSet {
		t.Fatal("transferred existing credentials when the destination changed")
	}
	assertSaved("", "")
}

func TestCustomMappedWebhookRunsOncePerMappingAndCancelsOldDelivery(t *testing.T) {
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
	deliveries := make(chan publish.Update, 8)
	cancelled := make(chan struct{}, 1)
	var attempted atomic.Int32
	manager.sendWebhook = func(ctx context.Context, webhook publish.Webhook, update publish.Update) error {
		attempted.Add(1)
		deliveries <- update
		if webhook.Method != "GET" || webhook.URL != "https://updates.example.com/?port=#{port}" {
			t.Error("unexpected custom Webhook settings")
		}
		if update.Port == first.Port() {
			<-ctx.Done()
			cancelled <- struct{}{}
			return ctx.Err()
		}
		return errors.New("test failure")
	}
	view, err := manager.Create(Rule{
		Name: "webhook", Enabled: true, Protocol: "udp", Listen: "127.0.0.1:0", Target: "127.0.0.1:59001",
		STUNServers: []string{server}, Interval: 300, WebhookURL: "https://updates.example.com/?port=#{port}",
		WebhookMethod: "GET", WebhookTrigger: "mapped",
	})
	if err != nil {
		t.Fatal(err)
	}
	assertDelivery := func(endpoint netip.AddrPort) {
		t.Helper()
		if got := take(t, deliveries); got.RuleID != view.Rule.ID || got.Event != "udp_mapping_observed" ||
			got.Address != endpoint.Addr().String() || got.Port != endpoint.Port() || got.URL != "" {
			t.Fatalf("unexpected mapped update %+v", got)
		}
	}
	assertDelivery(first)
	current.Store(second)
	if err := manager.Check(view.Rule.ID); err != nil {
		t.Fatal(err)
	}
	assertDelivery(second)
	take(t, cancelled)
	waitStatus(t, manager, func(s Status) bool { return s.Webhook == "Webhook 发送失败：test failure" })

	last := manager.List()[0].Status.CheckedAt
	// A loopback check can finish within the same wall-clock tick on Windows.
	time.Sleep(25 * time.Millisecond)
	if err := manager.Check(view.Rule.ID); err != nil {
		t.Fatal(err)
	}
	waitStatus(t, manager, func(s Status) bool { return s.CheckedAt.After(last) })
	if attempted.Load() != 2 {
		t.Fatalf("sent %d custom Webhooks after two mappings", attempted.Load())
	}
}
