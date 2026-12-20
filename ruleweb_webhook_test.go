package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"starpanel/internal/publish"
	"starpanel/internal/rules"
)

func TestRuleWebTestsUnsavedWebhookAgainstHTTPSAndLogsTheResult(t *testing.T) {
	const (
		testToken = "fixture-token-that-must-stay-private"
		endpoint  = "203.0.113.11:24443"
	)
	var sent atomic.Int32
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent.Add(1)
		body, err := io.ReadAll(r.Body)
		if r.URL.Path == "/health" {
			if err != nil || r.Method != http.MethodGet || len(body) != 0 {
				t.Error("unexpected GET health-check request")
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if err != nil || r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer "+testToken ||
			r.Header.Get("X-Mapping-Port") != "24443" || r.URL.Query().Get("ip") != "203.0.113.11" ||
			!strings.Contains(string(body), `"address":"`+endpoint+`"`) {
			t.Error("receiver got unexpected test request")
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, "accepted response contains "+testToken)
	}))
	t.Cleanup(receiver.Close)
	// Trust the fixture only within this non-parallel test process.
	oldTransport := http.DefaultTransport
	http.DefaultTransport = receiver.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = oldTransport })

	app := newRuleWebTestApp(t, rules.Options{
		Path: filepath.Join(t.TempDir(), "rules.json"), Admin: netip.MustParseAddrPort("127.0.0.1:8789"),
	})
	bearer := testToken
	view, err := app.rules.Create(rules.Rule{
		Name: "Test sender", Mode: "stun", Protocol: "tcp", Listen: "127.0.0.1:0", Target: "127.0.0.1:8080",
		WebhookURL: receiver.URL + "/update?ip=#{ip}", WebhookMethod: "POST", WebhookTrigger: "mapped",
		WebhookBody: "saved request body", WebhookBearerToken: &bearer,
		WebhookHeaders: &map[string]string{"X-Mapping-Port": "#{port}"},
	})
	if err != nil {
		t.Fatal(err)
	}
	handler := app.routes()
	id := view.Rule.ID
	longDraft := rules.Rule{
		Name: "Draft sender", Protocol: "tcp", WebhookURL: view.Rule.WebhookURL, WebhookMethod: "POST",
		WebhookBody:    `{"address":"#{address}","name":"#{rule_name}"}`,
		WebhookSuccess: "accepted", WebhookSuccessStatuses: "201", WebhookRetries: 2,
	}
	submit := func(csrf, testID, address string, draft rules.Rule) *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(struct {
			RuleID   string     `json:"rule_id"`
			Endpoint string     `json:"endpoint"`
			Rule     rules.Rule `json:"rule"`
		}{testID, address, draft})
		if err != nil {
			t.Fatal(err)
		}
		return sendRuleWebTestRequest(handler, http.MethodPost, app.host, "/api/rules/webhook/test", csrf, string(body))
	}
	assertRuleWebStatus(t, submit("", id, endpoint, longDraft), http.StatusForbidden)
	assertRuleWebStatus(t, submit(app.csrf, id, "not-an-ip:443", longDraft), http.StatusBadRequest)
	assertRuleWebStatus(t, submit(app.csrf, id, "", longDraft), http.StatusBadRequest)
	assertRuleWebStatus(t, submit(app.csrf, "absent", endpoint, longDraft), http.StatusNotFound)
	if sent.Load() != 0 {
		t.Fatal("an invalid or unauthorized test reached the receiver")
	}
	readResult := func(resp *httptest.ResponseRecorder) publish.WebhookResult {
		t.Helper()
		assertRuleWebStatus(t, resp, http.StatusOK)
		var result publish.WebhookResult
		if err := json.Unmarshal(resp.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(resp.Body.String(), testToken) {
			t.Fatal("test result exposed credentials or the raw response")
		}
		return result
	}
	if got := readResult(submit(app.csrf, id, endpoint, longDraft)); !got.OK ||
		got.StatusCode != http.StatusCreated || got.Matched == nil || !*got.Matched || got.Method != "POST" {
		t.Fatalf("successful test returned %+v", got)
	}
	longDraft.WebhookSuccess = "not present"
	if got := readResult(submit(app.csrf, id, endpoint, longDraft)); got.OK ||
		got.StatusCode != http.StatusCreated || got.Matched == nil || *got.Matched || got.Error == "" {
		t.Fatalf("failed match returned %+v", got)
	}
	if sent.Load() != 2 {
		t.Fatalf("test sends must execute once per click, got %d total requests", sent.Load())
	}
	got := app.rules.List()[0].Rule
	if got.Enabled || got.Name != "Test sender" || got.WebhookBody != "saved request body" || got.WebhookSuccess != "" {
		t.Fatalf("test unexpectedly modified the saved rule: %+v", got)
	}
	logs := sendRuleWebTestRequest(handler, http.MethodGet, app.host, "/api/rules/"+id+"/logs", "", "")
	assertRuleWebStatus(t, logs, http.StatusOK)
	var history struct {
		Events []rules.Event `json:"events"`
	}
	if err := json.Unmarshal(logs.Body.Bytes(), &history); err != nil || len(history.Events) < 4 {
		t.Fatalf("test delivery events missing: %s", logs.Body)
	}
	if strings.Contains(logs.Body.String(), testToken) ||
		strings.Contains(logs.Body.String(), "/update?") ||
		strings.Contains(logs.Body.String(), "accepted response contains") {
		t.Fatal("rule logs exposed the URL, credentials or raw response")
	}
	assertRuleWebStatus(t, sendRuleWebTestRequest(handler, http.MethodGet, app.host, "/api/rules/absent/logs", "", ""), http.StatusNotFound)
	staticDraft := rules.Rule{Protocol: "tcp", WebhookURL: receiver.URL + "/health", WebhookMethod: "GET"}
	if got := readResult(submit(app.csrf, "", "", staticDraft)); !got.OK ||
		got.StatusCode != http.StatusNoContent || got.Method != "GET" {
		t.Fatalf("static Webhook should not need a mapped endpoint: %+v", got)
	}
	if len(app.rules.List()) != 1 || sent.Load() != 3 {
		t.Fatal("testing a new draft should send one request without creating a rule")
	}
}
