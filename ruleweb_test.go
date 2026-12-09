package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"easypanel/internal/rules"
)

func TestRuleWebGuardsAndAssets(t *testing.T) {
	opts := rules.Options{
		Path: filepath.Join(t.TempDir(), "rules.json"), Admin: netip.MustParseAddrPort("127.0.0.1:8789"),
		VerifyKey: "verifier-test-key", WebhookToken: "webhook-test-token",
	}
	app := newRuleWebTestApp(t, opts)
	handler := app.routes()
	if w := sendRuleWebTestRequest(handler, http.MethodGet, "unrelated.example:8789", "/api/rules", "", ""); w.Code != http.StatusForbidden {
		t.Fatalf("rules accepted a foreign Host: %d %s", w.Code, w.Body)
	}
	for _, asset := range []struct{ path, contentType, content string }{
		{"/", "text/html", `src="/overview.js"`},
		{"/traversal", "text/html", `data-mode="stun"`},
		{"/forward", "text/html", `data-mode="forward"`},
		{"/overview.js", "text/javascript", "/api/overview"},
		{diagnosticsPath, "text/html", `src="/status.js"`},
		{"/rules.js", "text/javascript", "/api/rules"},
		{"/console.css", "text/css", ".console-shell"},
	} {
		w := sendRuleWebTestRequest(handler, http.MethodGet, app.host, asset.path, "", "")
		if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), asset.contentType) || !strings.Contains(w.Body.String(), asset.content) {
			t.Fatalf("unexpected response for %s: %d (%s)", asset.path, w.Code, w.Header().Get("Content-Type"))
		}
		csp := w.Header().Get("Content-Security-Policy")
		if w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(csp, "script-src 'self'") ||
			!strings.Contains(csp, "style-src 'self'") {
			t.Fatalf("missing asset headers for %s: %v", asset.path, w.Header())
		}
	}
	if w := sendRuleWebTestRequest(handler, http.MethodGet, app.host, "/rules", "", ""); w.Code != http.StatusMovedPermanently || w.Header().Get("Location") != "/traversal" {
		t.Fatalf("legacy /rules must redirect to /traversal: %d %q", w.Code, w.Header().Get("Location"))
	}
	const body = `{"name":"unauthorized","mode":"forward","protocol":"tcp","listen":"127.0.0.1:0","target":"127.0.0.1:8080"}`
	for _, request := range []struct{ path, token string }{
		{"/api/rules", ""},
		{"/api/rules?csrf=" + app.csrf, ""},
		{"/api/rules", "wrong-token"},
	} {
		w := sendRuleWebTestRequest(handler, http.MethodPost, app.host, request.path, request.token, body)
		if w.Code != http.StatusForbidden {
			t.Fatalf("mutation accepted without the CSRF header: %d %s", w.Code, w.Body)
		}
	}
	w := sendRuleWebTestRequest(handler, http.MethodGet, app.host, "/api/rules", "", "")
	var list struct {
		CSRF  string       `json:"csrf"`
		Rules []rules.View `json:"rules"`
	}
	response := w.Body.String()
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &list) != nil || list.CSRF != app.csrf || list.Rules == nil || len(list.Rules) != 0 {
		t.Fatalf("unexpected empty list: %d %s", w.Code, response)
	}
	if strings.Contains(response, opts.VerifyKey) || strings.Contains(response, opts.WebhookToken) {
		t.Fatal("rules API exposed global credentials")
	}
}

func TestRuleWebManagesMultipleRulesAndPersistsChanges(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "response from the forwarding target")
	}))
	t.Cleanup(upstream.Close)
	opts := rules.Options{Path: filepath.Join(t.TempDir(), "rules.json"), Admin: netip.MustParseAddrPort("127.0.0.1:8789")}
	app := newRuleWebTestApp(t, opts)
	handler := app.routes()
	send := func(method, path string, rule *rules.Rule) *httptest.ResponseRecorder {
		t.Helper()
		var body string
		if rule != nil {
			data, err := json.Marshal(rule)
			if err != nil {
				t.Fatal(err)
			}
			body = string(data)
		}
		return sendRuleWebTestRequest(handler, method, app.host, path, app.csrf, body)
	}
	list := func() map[string]rules.View {
		t.Helper()
		w := send(http.MethodGet, "/api/rules", nil)
		var data struct {
			Rules []rules.View `json:"rules"`
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &data) != nil {
			t.Fatalf("GET rules: %d %s", w.Code, w.Body)
		}
		byName := make(map[string]rules.View)
		for _, view := range data.Rules {
			byName[view.Rule.Name] = view
		}
		return byName
	}
	forward := rules.Rule{
		Name: "Web forward", Enabled: true, Mode: "forward", Protocol: "tcp",
		Listen: "127.0.0.1:0", Target: strings.TrimPrefix(upstream.URL, "http://"),
	}
	probe := rules.Rule{
		Name: "UDP mapping", Mode: "stun", Protocol: "udp",
		Listen: "127.0.0.1:0", Target: "127.0.0.1:8081", STUNServers: []string{"127.0.0.1:3478"},
	}
	for _, rule := range []*rules.Rule{&forward, &probe} {
		assertRuleWebStatus(t, send(http.MethodPost, "/api/rules", rule), http.StatusCreated)
	}
	views := list()
	forwardView, probeView := views[forward.Name], views[probe.Name]
	if len(views) != 2 || forwardView.Rule.ID == "" || probeView.Rule.ID == "" || forwardView.Rule.ID == probeView.Rule.ID || probeView.Status.Phase != "disabled" {
		t.Fatalf("unexpected created rules: %+v", views)
	}
	forwardPath := "/api/rules/" + forwardView.Rule.ID
	probePath := "/api/rules/" + probeView.Rule.ID
	assertRuleWebStatus(t, send(http.MethodPost, forwardPath+"/check", nil), http.StatusAccepted)
	deadline := time.Now().Add(3 * time.Second)
	for forwardView.Status.Phase != "reachable" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
		forwardView = list()[forward.Name]
	}
	if forwardView.Status.Phase != "reachable" || forwardView.Status.Local == "" {
		t.Fatalf("forward rule did not become reachable locally: %+v", forwardView.Status)
	}
	client := http.Client{Timeout: 2 * time.Second}
	res, err := client.Get("http://" + forwardView.Status.Local + "/")
	if err != nil {
		t.Fatal(err)
	}
	result, err := io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil || res.StatusCode != http.StatusOK || string(result) != "response from the forwarding target" {
		t.Fatalf("unusable local forward: %d %q %v", res.StatusCode, result, err)
	}
	patch := func(token, body string) *httptest.ResponseRecorder {
		return sendRuleWebTestRequest(handler, http.MethodPatch, app.host, forwardPath, token, body)
	}
	assertRuleWebStatus(t, patch("", `{"enabled":false}`), http.StatusForbidden)
	assertRuleWebStatus(t, patch(app.csrf, `{"name":"overwritten"}`), http.StatusBadRequest)
	assertRuleWebStatus(t, patch(app.csrf, `{"enabled":false}`), http.StatusOK)
	if view := list()[forward.Name]; view.Rule.Enabled || view.Rule.Target != forward.Target || view.Status.Phase != "disabled" {
		t.Fatalf("disabling the rule returned unexpected state: %+v", view)
	}
	assertRuleWebStatus(t, patch(app.csrf, `{"enabled":true}`), http.StatusOK)
	if !list()[forward.Name].Rule.Enabled {
		t.Fatal("quick enable did not persist the enabled state")
	}
	probe.Name = "Renamed UDP mapping"
	assertRuleWebStatus(t, send(http.MethodPut, probePath, &probe), http.StatusOK)
	modified := list()[probe.Name]
	if modified.Rule.ID != probeView.Rule.ID || len(modified.Rule.STUNServers) != 1 || modified.Rule.STUNServers[0] != probe.STUNServers[0] {
		t.Fatalf("updated rule settings: %+v", modified.Rule)
	}
	assertRuleWebStatus(t, send(http.MethodDelete, forwardPath, nil), http.StatusNoContent)
	if w := send(http.MethodPost, forwardPath+"/check", nil); w.Code != http.StatusNotFound {
		t.Fatalf("checked a deleted rule: %d %s", w.Code, w.Body)
	}
	app.rules.Close()
	reopened := newRuleWebTestApp(t, opts)
	handler = reopened.routes()
	views = list()
	if len(views) != 1 || views[probe.Name].Rule.ID != probeView.Rule.ID {
		t.Fatalf("reopened unexpected rules: %+v", views)
	}
}

func newRuleWebTestApp(t *testing.T, opts rules.Options) *webApp {
	t.Helper()
	manager, err := rules.Open(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.Close)
	return &webApp{ctx: t.Context(), host: opts.Admin.String(), csrf: "rules-test-csrf", rules: manager}
}

func sendRuleWebTestRequest(handler http.Handler, method, host, path, token, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://"+host+path, strings.NewReader(body))
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		r.Header.Set("X-CSRF-Token", token)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	return w
}

func assertRuleWebStatus(t *testing.T, w *httptest.ResponseRecorder, expected int) {
	t.Helper()
	if w.Code != expected {
		t.Fatalf("expected %d, got %d %s", expected, w.Code, w.Body)
	}
}
