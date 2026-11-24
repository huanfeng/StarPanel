package main

import (
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"easypanel/internal/rules"
	"easypanel/internal/stun"
	"easypanel/internal/stunconfig"
)

func TestSTUNSettingsUpdateInheritedRuleOnSameSocket(t *testing.T) {
	const firstMapping = "198.51.100.10:30001"
	const secondMapping = "198.51.100.10:30002"
	first := testUDPSTUN(t, firstMapping)
	second := testUDPSTUN(t, secondMapping)
	path := filepath.Join(t.TempDir(), "rules.json")
	store, err := stunconfig.Open(path+".stun.json", nil, []string{first})
	if err != nil {
		t.Fatal(err)
	}
	app := newRuleWebTestApp(t, rules.Options{
		Path: path, Admin: netip.MustParseAddrPort("127.0.0.1:8789"), DefaultServers: store.Servers,
	})
	app.stunSettings = store
	handler := app.routes()

	for _, entry := range []rules.Rule{
		{Name: "Inherited", Enabled: true, Mode: "stun", Protocol: "udp", Listen: "127.0.0.1:0", Target: "127.0.0.1:5353", Interval: 300},
		{Name: "Pinned", Enabled: true, Mode: "stun", Protocol: "udp", Listen: "127.0.0.1:0", Target: "127.0.0.1:5353", Interval: 300, STUNServers: []string{first}},
	} {
		if _, err := app.rules.Create(entry); err != nil {
			t.Fatal(err)
		}
	}
	waitMapping := func(name, mapped string) rules.Status {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			for _, view := range app.rules.List() {
				if view.Rule.Name == name && view.Status.Mapped == mapped && view.Status.Local != "" {
					return view.Status
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("expected rule %q to report mapping %s: %+v", name, mapped, app.rules.List())
		return rules.Status{}
	}
	inherited := waitMapping("Inherited", firstMapping)
	pinned := waitMapping("Pinned", firstMapping)
	body, err := json.Marshal(stunconfig.Config{
		UDPManual: first + "\n" + second,
		UDPActive: &[]string{second, first},
	})
	if err != nil {
		t.Fatal(err)
	}
	set := func(csrf string) int {
		return sendRuleWebTestRequest(handler, http.MethodPut, app.host, "/api/stun", csrf, string(body)).Code
	}
	if got := set(""); got != http.StatusForbidden {
		t.Fatalf("settings write without CSRF returned %d", got)
	}
	if got := set(app.csrf); got != http.StatusOK {
		t.Fatalf("settings update returned %d", got)
	}
	if after := waitMapping("Inherited", secondMapping); after.Local != inherited.Local {
		t.Fatalf("updating the global server changed the listener: %s to %s", inherited.Local, after.Local)
	}
	for _, view := range app.rules.List() {
		if view.Rule.Name == "Pinned" && (view.Status.Mapped != firstMapping || view.Status.Local != pinned.Local) {
			t.Fatalf("rule override changed with global settings: %+v", view)
		}
	}
}

func testUDPSTUN(t *testing.T, mapped string) string {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	endpoint := netip.MustParseAddrPort(mapped)
	go func() {
		buf := make([]byte, 576)
		for {
			n, from, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if reply, ok := stun.BindingResponse(buf[:n], endpoint); ok {
				_, _ = conn.WriteToUDPAddrPort(reply, from)
			}
		}
	}()
	return conn.LocalAddr().String()
}
