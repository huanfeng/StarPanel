package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"starpanel/internal/rules"
)

func TestFeatureHubDefaultsAndPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "features.json")
	hub, err := openFeatureHub(path)
	if err != nil {
		t.Fatal(err)
	}
	if !hub.Enabled(featureRules) || hub.Enabled(featureDDNS) || hub.Enabled(featureProxy) || hub.Enabled(featureACME) || hub.Enabled(featureEasyTier) {
		t.Fatalf("unexpected defaults: %+v", hub.List())
	}
	started, stopped := 0, 0
	hub.Register(featureDDNS, func() (func(), error) { started++; return func() { stopped++ }, nil })
	if err := hub.Set(featureDDNS, true); err != nil || started != 1 {
		t.Fatalf("enable: err=%v started=%d", err, started)
	}
	if err := hub.Set(featureDDNS, true); err != nil || started != 1 {
		t.Fatalf("enabling twice must not restart: err=%v started=%d", err, started)
	}
	if err := hub.Set(featureDDNS, false); err != nil || stopped != 1 {
		t.Fatalf("disable: err=%v stopped=%d", err, stopped)
	}
	if err := hub.Set(featureDDNS, true); err != nil {
		t.Fatal(err)
	}
	reopened, err := openFeatureHub(path)
	if err != nil || !reopened.Enabled(featureDDNS) {
		t.Fatalf("persisted flag lost: err=%v %+v", err, reopened.List())
	}
	hub.Close()
	if stopped != 2 {
		t.Fatalf("Close must stop running features, stopped=%d", stopped)
	}
}

func TestFeatureHubStartupOnlyStartsEnabledFeatures(t *testing.T) {
	hub, _ := openFeatureHub("")
	started := map[string]bool{}
	for _, f := range featureOrder {
		name := f.Name
		hub.Register(name, func() (func(), error) { started[name] = true; return func() {}, nil })
	}
	if err := hub.StartEnabled(); err != nil {
		t.Fatal(err)
	}
	if len(started) != 1 || !started[featureRules] {
		t.Fatalf("only default-on features may start, got %v", started)
	}
}

func TestFeatureHubStartFailureKeepsState(t *testing.T) {
	hub, _ := openFeatureHub(filepath.Join(t.TempDir(), "features.json"))
	hub.Register(featureProxy, func() (func(), error) { return nil, errors.New("boom") })
	if err := hub.Set(featureProxy, true); err == nil {
		t.Fatal("expected start failure")
	}
	if hub.Enabled(featureProxy) {
		t.Fatal("failed start must leave the feature disabled")
	}
	if err := hub.Set("nope", true); !errors.Is(err, errFeatureUnknown) {
		t.Fatalf("unknown feature: %v", err)
	}
}

func TestDisabledFeaturesAnswerWithoutManagers(t *testing.T) {
	hub, _ := openFeatureHub("")
	app := &webApp{ctx: t.Context(), host: "127.0.0.1:1", csrf: "csrf", features: hub}
	handler := app.routes()
	for _, path := range []string{"/api/rules", "/api/ddns", "/api/proxy"} {
		w := sendRuleWebTestRequest(handler, http.MethodGet, app.host, path, app.csrf, "")
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"disabled":true`) {
			t.Fatalf("GET %s while disabled: %d %s", path, w.Code, w.Body)
		}
	}
	for _, path := range []string{"/api/ddns", "/api/proxy/sites", "/api/rules"} {
		w := sendRuleWebTestRequest(handler, http.MethodPost, app.host, path, app.csrf, `{}`)
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `"disabled":true`) {
			t.Fatalf("POST %s while disabled: %d %s", path, w.Code, w.Body)
		}
	}
}

func TestFeatureListCountsActiveItems(t *testing.T) {
	opts := rules.Options{Path: filepath.Join(t.TempDir(), "rules.json"), Admin: netip.MustParseAddrPort("127.0.0.1:8789")}
	app := newRuleWebTestApp(t, opts)
	app.features, _ = openFeatureHub("")
	handler := app.routes()
	for _, body := range []string{
		`{"name":"on","enabled":true,"mode":"forward","protocol":"tcp","listen":"127.0.0.1:0","target":"127.0.0.1:8080"}`,
		`{"name":"off","enabled":false,"mode":"forward","protocol":"tcp","listen":"127.0.0.1:0","target":"127.0.0.1:8081"}`,
	} {
		if w := sendRuleWebTestRequest(handler, http.MethodPost, app.host, "/api/rules", app.csrf, body); w.Code != http.StatusCreated && w.Code != http.StatusOK {
			t.Fatalf("create rule: %d %s", w.Code, w.Body)
		}
	}
	w := sendRuleWebTestRequest(handler, http.MethodGet, app.host, "/api/features", "", "")
	var list struct {
		Features []featureView `json:"features"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	for _, f := range list.Features {
		if want := map[string]int{featureRules: 1}[f.Name]; f.Active != want {
			t.Fatalf("%s active = %d, want %d", f.Name, f.Active, want)
		}
	}
}
