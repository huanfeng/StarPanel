package main

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"starpanel/internal/rules"
)

func TestOverviewReportsDisabledFeaturesWithoutTouchingManagers(t *testing.T) {
	hub, _ := openFeatureHub("")
	app := &webApp{ctx: t.Context(), host: "127.0.0.1:1", csrf: "c", features: hub, tlsMode: "self-signed", started: time.Now().Add(-90 * time.Second)}
	got := app.buildOverview(time.Now())
	raw, _ := json.Marshal(got)
	var decoded struct {
		System struct {
			TLS    string `json:"tls"`
			Uptime int64  `json:"uptime_seconds"`
		} `json:"system"`
		Rules struct {
			Enabled bool `json:"enabled"`
		} `json:"rules"`
		DDNS  map[string]any `json:"ddns"`
		Proxy map[string]any `json:"proxy"`
		ACME  map[string]any `json:"acme"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.System.TLS != "self-signed" || decoded.System.Uptime < 89 {
		t.Fatalf("system block wrong: %+v", decoded.System)
	}
	if decoded.Rules.Enabled {
		t.Fatal("rules manager is nil, block must report disabled")
	}
	for name, block := range map[string]map[string]any{"ddns": decoded.DDNS, "proxy": decoded.Proxy, "acme": decoded.ACME} {
		if len(block) != 1 || block["enabled"] != false {
			t.Fatalf("%s: a disabled feature must be exactly {enabled:false}, got %v", name, block)
		}
	}
}

func TestOverviewSplitsRulesByModeAndCountsStates(t *testing.T) {
	dir := t.TempDir()
	app := newRuleWebTestApp(t, rules.Options{Path: dir + "/rules.json", Admin: netip.MustParseAddrPort("127.0.0.1:1")})
	m := app.rulesM()
	for _, r := range []rules.Rule{
		{Name: "fwd", Enabled: true, Mode: "forward", Protocol: "tcp", Listen: "127.0.0.1:0", Target: "127.0.0.1:9"},
		{Name: "off", Enabled: false, Mode: "forward", Protocol: "tcp", Listen: "127.0.0.1:0", Target: "127.0.0.1:9"},
	} {
		if _, err := m.Create(r); err != nil {
			t.Fatal(err)
		}
	}
	block := overviewRules{Enabled: true}
	summarizeRules(&block, m.List())
	if block.Forward == nil || block.Forward.Total != 2 || block.Forward.Enabled != 1 || len(block.Forward.Items) != 2 {
		t.Fatalf("forward summary wrong: %+v", block.Forward)
	}
	if block.STUN == nil || block.STUN.Total != 0 || block.STUN.Items == nil {
		t.Fatalf("stun summary must be an empty (non-nil) list: %+v", block.STUN)
	}
	for _, it := range block.Forward.Items {
		if it.Name == "off" && it.Phase != "disabled" {
			t.Fatalf("a disabled rule must report phase disabled, got %q", it.Phase)
		}
	}
}

func TestOverviewEndpointIsServed(t *testing.T) {
	hub, _ := openFeatureHub("")
	app := &webApp{ctx: t.Context(), host: "127.0.0.1:1", csrf: "c", features: hub}
	mux := http.NewServeMux()
	app.overviewRoutes(mux)
	w := sendRuleWebTestRequest(mux, http.MethodGet, app.host, "/api/overview", "", "")
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("overview endpoint: %d %s", w.Code, w.Header().Get("Content-Type"))
	}
}
