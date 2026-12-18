package rules

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"strings"
	"testing"
	"time"

	"easypanel/internal/publish"
	"easypanel/internal/stun"
)

func TestMappingChangesCancelStaleVerificationAndRetryWebhook(t *testing.T) {
	first := netip.MustParseAddrPort("198.51.100.10:32001")
	second := netip.MustParseAddrPort("198.51.100.10:32002")
	third := netip.MustParseAddrPort("198.51.100.11:32002")
	var current atomic.Value
	current.Store(first)
	server := mockMappingServer(t, &current)

	manager, err := Open(t.Context(), Options{Path: filepath.Join(t.TempDir(), "rules.json"), WebhookToken: "webhook-token"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.Close)
	probes := make(chan netip.AddrPort, 8)
	cancelled := make(chan struct{}, 1)
	deliveries := make(chan publish.Update, 8)
	var attempts atomic.Int32
	manager.verifyEndpoint = func(ctx context.Context, _ Rule, _ string, endpoint netip.AddrPort) (publish.Update, error) {
		probes <- endpoint
		if endpoint == second {
			<-ctx.Done()
			cancelled <- struct{}{}
			return publish.Update{}, ctx.Err()
		}
		return publish.Update{
			Event: "udp_endpoint_verified", Transport: "udp",
			Address: endpoint.Addr().String(), Port: endpoint.Port(), Checked: time.Now().UTC(),
		}, nil
	}
	manager.sendUpdate = func(_ context.Context, url, token string, update publish.Update) error {
		if url != "https://updates.example.com/" || token != "webhook-token" {
			t.Errorf("unexpected webhook configuration")
		}
		deliveries <- update
		if attempts.Add(1) == 1 {
			return errors.New("test failure")
		}
		return nil
	}
	view, err := manager.Create(Rule{
		Name: "udp-test", Enabled: true, Protocol: "udp", Listen: "127.0.0.1:0",
		Target: "127.0.0.1:59001", STUNServers: []string{server}, Interval: 300,
		VerifyURL: "https://probe.example.com/verify", WebhookURL: "https://updates.example.com/",
	})
	if err != nil {
		t.Fatal(err)
	}
	id := view.Rule.ID
	check := func() {
		t.Helper()
		if err := manager.Check(id); err != nil {
			t.Fatal(err)
		}
	}
	probe := func(expected netip.AddrPort) {
		t.Helper()
		if got := take(t, probes); got != expected {
			t.Fatalf("probe %s, want %s", got, expected)
		}
	}
	delivery := func(expected netip.AddrPort) {
		t.Helper()
		update := take(t, deliveries)
		if update.RuleID != id || update.RuleName != view.Rule.Name || update.Address != expected.Addr().String() ||
			update.Port != expected.Port() || update.Event != "udp_endpoint_verified" || update.DNS != nil {
			t.Fatalf("unexpected webhook: %+v", update)
		}
	}
	probe(first)
	delivery(first)
	waitStatus(t, manager, func(s Status) bool { return s.Webhook == "Webhook 发送失败：test failure" })
	check()
	probe(first)
	delivery(first)
	waitStatus(t, manager, func(s Status) bool { return s.Webhook == "Webhook 已发送" })
	check()
	probe(first)

	current.Store(second)
	check()
	probe(second)
	waitStatus(t, manager, func(s Status) bool { return s.Phase == "observed" && s.Mapped == second.String() })
	current.Store(third)
	check()
	probe(third)
	take(t, cancelled)
	delivery(third)
	waitStatus(t, manager, func(s Status) bool {
		return s.Phase == "reachable" && s.Mapped == third.String() && s.Webhook == "Webhook 已发送"
	})
	if count := attempts.Load(); count != 3 {
		t.Fatalf("sent %d Webhooks, want 3", count)
	}
}

func mockMappingServer(t *testing.T, current *atomic.Value) string {
	t.Helper()
	server, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := server.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if reply, ok := stun.BindingResponse(buf[:n], current.Load().(netip.AddrPort)); ok {
				_, _ = server.WriteToUDPAddrPort(reply, from)
			}
		}
	}()
	return server.LocalAddr().String()
}

func TestRuleRestoresListenerWhenInterfaceReturns(t *testing.T) {
	manager, err := Open(t.Context(), Options{Path: filepath.Join(t.TempDir(), "rules.json")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.Close)
	var online atomic.Bool
	online.Store(true)
	manager.interfaces = func() []Interface {
		if !online.Load() {
			return nil
		}
		return []Interface{{"test-nic", []string{"127.0.0.1"}}}
	}
	_, err = manager.Create(Rule{
		Name: "network-test", Enabled: true, Mode: "forward", Protocol: "tcp",
		Listen: "0.0.0.0:0", Interface: "test-nic", Target: "127.0.0.1:59002",
	})
	if err != nil {
		t.Fatal(err)
	}
	waitStatus(t, manager, func(s Status) bool { return s.Phase == "reachable" && s.Local != "" })
	old := manager.List()[0].Status.Local
	online.Store(false)
	waitStatus(t, manager, func(s Status) bool { return s.Phase == "error" && s.Local == "" })
	if conn, err := net.DialTimeout("tcp4", old, 100*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Fatal("listener remained open after interface disappeared")
	}
	online.Store(true)
	waitStatus(t, manager, func(s Status) bool { return s.Phase == "reachable" && s.Local != "" })
}

func take[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for rule")
		var zero T
		return zero
	}
}

func waitStatus(t *testing.T, manager *Manager, ready func(Status) bool) {
	t.Helper()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		status := manager.List()[0].Status
		if ready(status) {
			return
		}
		select {
		case <-timer.C:
			t.Fatalf("last status: %+v", status)
		case <-ticker.C:
		}
	}
}

func TestAutoListenUsesDefaultRouteAddress(t *testing.T) {
	manager, err := Open(t.Context(), Options{Path: filepath.Join(t.TempDir(), "rules.json")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.Close)
	manager.interfaces = func() []Interface { return []Interface{{"lo-test", []string{"127.0.0.1"}}} }
	manager.defaultAddr = func() (netip.Addr, error) { return netip.MustParseAddr("127.0.0.1"), nil }
	view, err := manager.Create(Rule{Name: "auto", Enabled: true, Mode: "forward", Protocol: "tcp", Target: "127.0.0.1:59003"})
	if err != nil {
		t.Fatal(err)
	}
	if view.Rule.Listen != "0.0.0.0:0" {
		t.Fatalf("empty listen normalized to %q", view.Rule.Listen)
	}
	waitStatus(t, manager, func(s Status) bool {
		return s.Local != "" && strings.HasPrefix(s.Local, "127.0.0.1:") && strings.HasPrefix(s.Network, "自动 / lo-test")
	})
}

func TestSelfForwardIsRejected(t *testing.T) {
	endpoint := netip.MustParseAddrPort("192.168.1.10:18080")
	if err := selfForward("192.168.1.10:18080", endpoint); err == nil {
		t.Fatal("accepted a target equal to the listen endpoint")
	}
	for _, target := range []string{"192.168.1.10:8080", "127.0.0.1:18080", ""} {
		if err := selfForward(target, endpoint); err != nil {
			t.Fatalf("rejected %q: %v", target, err)
		}
	}
	if err := selfForward("192.168.1.10:18080", netip.MustParseAddrPort("192.168.1.10:0")); err != nil {
		t.Fatalf("random port cannot loop: %v", err)
	}
	rule := Rule{Name: "loop", Protocol: "tcp", Listen: "192.168.1.10:18080", Target: "192.168.1.10:18080"}
	if err := rule.normalize(); err == nil {
		t.Fatal("normalize accepted a target equal to the listen address")
	}
}
