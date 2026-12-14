package publish

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCustomGETExpandsURLAndSendsCustomAuthorization(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != "GET" || r.URL.Path != "/set/32000" || r.URL.Query().Get("ip") != "198.51.100.10" ||
			r.Header.Get("Authorization") != "Custom example" || r.Header.Get("X-Test") != "example" {
			t.Errorf("unexpected request method, URL or headers")
		}
		data, err := io.ReadAll(r.Body)
		if len(data) != 0 || err != nil {
			t.Errorf("GET received a request body or read error")
		}
		_, _ = io.WriteString(w, "updated")
	}))
	defer server.Close()
	webhook := Webhook{
		URL: strings.Replace(server.URL, "https://", "https\\://", 1) + "/set/#{port}?ip=#{ip}", Method: "get",
		Headers: map[string]string{"authorization": "Custom example", "x-test": "example"}, SuccessContains: "updated",
	}
	update := Update{Address: "198.51.100.10", Port: 32000}
	if err := sendWebhook(t.Context(), webhook, update, server.Client().Transport); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 1 {
		t.Fatalf("got %d requests, want 1", requests.Load())
	}
}

func TestCustomWebhookRetriesUntilResponseMatches(t *testing.T) {
	var attempts atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if r.Method != "PATCH" || r.Header.Get("Authorization") != "Bearer example" ||
			r.Header.Get("Content-Type") != "application/json" || err != nil ||
			string(data) != "{\"url\":\"https://198.51.100.10:32000\"}" {
			t.Error("incorrect request method, headers or expanded body")
		}
		if attempts.Add(1) == 1 {
			_, _ = io.WriteString(w, "not ready")
			return
		}
		_, _ = io.WriteString(w, "{\"state\":\"updated\"}")
	}))
	defer server.Close()
	webhook := Webhook{
		URL: server.URL, Method: "PATCH", Body: "{\"url\":\"https\\://#{address}\"}", BearerToken: "example",
		SuccessContains: "\"updated\"", Retries: 1, RetryIntervalSeconds: 1,
	}
	started := time.Now()
	update := Update{Address: "198.51.100.10", Port: 32000}
	if err := sendWebhook(t.Context(), webhook, update, server.Client().Transport); err != nil {
		t.Fatal(err)
	}
	if attempts.Load() != 2 || time.Since(started) < time.Second {
		t.Fatalf("retried %d times in %s", attempts.Load(), time.Since(started))
	}
}

func TestWebhookPreservesIntentionalEscapingAndPlainText(t *testing.T) {
	for _, body := range []string{
		"{\"notes\":\"https\\\\://#{address}\"}",
		"literal https\\://#{address}",
	} {
		webhook := Webhook{URL: "https://updates.example.com", Method: "POST", Body: body}
		if err := webhook.Normalize(); err != nil {
			t.Fatal(err)
		}
		if webhook.Body != body {
			t.Fatal("modified an intentional escape")
		}
	}
}

func TestCustomWebhookCancelsRetryAndNeverFollowsRedirect(t *testing.T) {
	var redirected atomic.Bool
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	initial := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/destination" {
			redirected.Store(true)
			return
		}
		http.Redirect(w, r, "/destination", http.StatusTemporaryRedirect)
		close(initial)
	}))
	defer server.Close()
	webhook := Webhook{
		URL: server.URL, Method: "POST", BearerToken: "example", Retries: 2, RetryIntervalSeconds: 300,
	}
	result := make(chan error, 1)
	go func() {
		result <- sendWebhook(ctx, webhook, Update{Address: "198.51.100.10", Port: 32000}, server.Client().Transport)
	}()
	select {
	case <-initial:
		cancel()
	case <-time.After(5 * time.Second):
		t.Fatal("did not receive initial request")
	}
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) || redirected.Load() {
			t.Fatalf("canceled webhook result %v, redirect followed %v", err, redirected.Load())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancel did not interrupt retry interval")
	}
}

func TestCustomWebhookFailuresDoNotExposeResponseOrRequestSecrets(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, "response-secret")
	}))
	defer server.Close()
	webhook := Webhook{URL: server.URL + "?secret=url-secret", Method: "GET", BearerToken: "auth-secret"}
	err := sendWebhook(t.Context(), webhook, Update{Address: "198.51.100.10", Port: 32000}, server.Client().Transport)
	if err == nil || !strings.Contains(err.Error(), "401") || strings.Contains(err.Error(), "secret") {
		t.Fatalf("unexpected error %v", err)
	}
	webhook.Headers = map[string]string{"x-custom": "header-secret\r\nContent-Length: 0"}
	if err := webhook.Normalize(); err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatalf("invalid headers returned error %v", err)
	}
}

func TestWebhookTemplatesKeepMetadataInItsHTTPAndJSONComponents(t *testing.T) {
	const (
		ruleID   = "route/42"
		ruleName = "家庭 \"服务\"/x?extra=yes&admin=true#fragment"
	)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if path := r.URL.EscapedPath(); path != "/set/route%2F42" {
			t.Errorf("escaped path = %q", path)
		}
		if query := r.URL.Query(); len(query) != 1 || query.Get("name") != ruleName {
			t.Error("metadata changed the shape of the query")
		}
		if r.Header.Get("X-Rule-Event") != "route/42:tcp:tcp_mapping_observed" {
			t.Error("unexpected header template expansion")
		}
		var payload struct {
			Name string
			Port int
			Note string
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || payload.Name != ruleName ||
			payload.Port != 4466 || payload.Note != "service: "+ruleName {
			t.Error("JSON metadata was not escaped or the numeric port changed type")
		}
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, "already applied")
	}))
	defer server.Close()
	webhook := Webhook{
		URL: server.URL + "/set/#{rule_id}?name=#{rule_name}", Method: "PATCH", SuccessStatuses: "200, 409",
		Body:    "{\"name\":#{rule_name},\"port\":#{port},\"note\":\"service: #{rule_name}\"}",
		Headers: map[string]string{"x-rule-event": "#{rule_id}:#{protocol}:#{event}"}, SuccessContains: "already applied",
	}
	update := Update{RuleID: ruleID, RuleName: ruleName, Transport: "tcp", Event: "tcp_mapping_observed", Address: "198.51.100.10", Port: 4466}
	result, err := deliverWebhook(t.Context(), webhook, update, nil, server.Client().Transport, false)
	if err != nil || !result.OK || !result.Attempted || result.StatusCode != http.StatusConflict ||
		result.Method != "PATCH" || result.Matched == nil || !*result.Matched || result.Error != "" {
		t.Fatalf("unexpected delivery result: %+v %v", result, err)
	}
}

func TestWebhookRetryReportsEachAttemptAndBackoffWithoutSecrets(t *testing.T) {
	var attempts atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, "response-secret")
	}))
	defer server.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	webhook := Webhook{
		URL: server.URL + "/secret-path?key=url-secret", Method: "POST", BearerToken: "token-secret",
		Body: "{\"token\":\"body-secret\"}", Retries: 4, RetryIntervalSeconds: 1, RetryStrategy: "exponential",
	}
	var events []WebhookAttempt
	update := Update{Address: "198.51.100.10", Port: 4466}
	result, err := deliverWebhook(ctx, webhook, update, func(attempt WebhookAttempt) {
		events = append(events, attempt)
		if attempt.Stage == "retry" && attempt.Number == 2 {
			cancel()
		}
	}, server.Client().Transport, false)
	if !errors.Is(err, context.Canceled) || result.OK || attempts.Load() != 2 {
		t.Fatalf("unexpected cancellation: result=%+v error=%v attempts=%d", result, err, attempts.Load())
	}
	var stages []string
	var delays []int64
	for _, event := range events {
		stages = append(stages, event.Stage)
		if event.Total != 5 || event.Result.Method != "POST" {
			t.Fatalf("unexpected attempt metadata: %+v", event)
		}
		if event.Stage == "retry" {
			delays = append(delays, event.RetryInMS)
		}
		if event.Stage == "finish" && (event.Result.OK || event.Result.StatusCode != http.StatusTooManyRequests || event.Result.Error == "") {
			t.Fatalf("unexpected attempt result: %+v", event.Result)
		}
	}
	if !reflect.DeepEqual(stages, []string{"start", "finish", "retry", "start", "finish", "retry"}) ||
		!reflect.DeepEqual(delays, []int64{1000, 2000}) {
		t.Fatalf("unexpected events: stages=%v delays=%v", stages, delays)
	}
	data, err := json.Marshal(events)
	if err != nil || strings.Contains(string(data), "secret") {
		t.Fatal("serialized attempts exposed request or response data")
	}
	webhook.RetryIntervalSeconds = 200
	if got := webhook.retryDelay(2); got != 300*time.Second {
		t.Fatalf("uncapped exponential delay: %s", got)
	}
}

func TestWebhookOneShotReportsMismatchWithoutRetrying(t *testing.T) {
	var attempts atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(w, "unrelated")
	}))
	defer server.Close()
	var observed []WebhookAttempt
	webhook := Webhook{
		URL: server.URL, Method: "GET", Retries: 3, TimeoutSeconds: 1, SuccessStatuses: "2XX", SuccessContains: "ready",
	}
	result, err := deliverWebhook(t.Context(), webhook, Update{Address: "198.51.100.10", Port: 4466}, func(attempt WebhookAttempt) {
		observed = append(observed, attempt)
	}, server.Client().Transport, true)
	if err == nil || result.OK || !result.Attempted || result.StatusCode != http.StatusAccepted || result.Matched == nil || *result.Matched ||
		attempts.Load() != 1 || len(observed) != 2 || observed[1].Stage != "finish" || observed[1].Total != 1 {
		t.Fatalf("unexpected test delivery: result=%+v error=%v attempts=%d", result, err, attempts.Load())
	}
}

func TestWebhookIPv6AuthorityAndValidation(t *testing.T) {
	values := webhookValues{endpoint: netip.MustParseAddrPort("[2001:db8::1]:32000")}
	for _, template := range []string{
		"https://#{ip}:#{port}/set",
		"https://[#{ip}]:#{port}/set",
		"https://#{address}/set",
	} {
		if got := values.URL(template); got != "https://[2001:db8::1]:32000/set" || !HTTPSURL(got) {
			t.Errorf("expanding %q produced %q", template, got)
		}
	}
	for _, statuses := range []string{"99", "600", "20x", "200,", "205..209"} {
		webhook := Webhook{URL: "https://updates.example.com", Method: "POST", SuccessStatuses: statuses}
		if err := webhook.Normalize(); err == nil {
			t.Errorf("accepted invalid statuses %q", statuses)
		}
	}
	webhook := Webhook{URL: "https://updates.example.com", Method: "GET", TimeoutSeconds: MaxWebhookTimeout + 1}
	if err := webhook.Normalize(); err == nil {
		t.Fatal("accepted a timeout over the limit")
	}
}

func TestWebhookTimeoutReturnsSanitizedResult(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer server.Close()
	webhook := Webhook{URL: server.URL + "?secret=test-secret", Method: "GET", TimeoutSeconds: 1}
	result, err := deliverWebhook(t.Context(), webhook, Update{Address: "198.51.100.10", Port: 4466}, nil, server.Client().Transport, true)
	if err == nil || !result.Attempted || result.OK || result.StatusCode != 0 || result.ElapsedMS < 900 ||
		result.Error != "Webhook 请求超时" || strings.Contains(err.Error(), "test-secret") {
		t.Fatalf("unexpected timeout result: %+v %v", result, err)
	}
}

func TestDDNSWebhookVariablesAndPortlessUpdate(t *testing.T) {
	var gotPath, gotQuery string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotQuery = r.URL.Path, r.URL.RawQuery
		data, _ := io.ReadAll(r.Body)
		if string(data) != "{\"host\":\"a.example.com\",\"ip\":\"2001:db8::1\",\"family\":\"ipv6\"}" {
			t.Errorf("unexpected body %s", data)
		}
	}))
	defer server.Close()
	webhook := Webhook{
		URL:  server.URL + "/dns/#{domain}?v=#{ip_version}&ip=#{ip}",
		Body: "{\"host\":\"#{domain}\",\"ip\":\"#{ip}\",\"family\":\"#{ip_version}\"}", Method: "POST",
	}
	update := Update{Event: "ddns_update", Transport: "ddns", Address: "2001:db8::1", Domain: "a.example.com", IPVersion: "ipv6"}
	if err := sendWebhook(t.Context(), webhook, update, server.Client().Transport); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/dns/a.example.com" || gotQuery != "v=ipv6&ip=2001:db8::1" {
		t.Fatalf("got %s?%s", gotPath, gotQuery)
	}
	// 没有域名时仍要求有效端口。
	update.Domain = ""
	if err := sendWebhook(t.Context(), webhook, update, server.Client().Transport); err == nil {
		t.Fatal("portless non-DDNS update accepted")
	}
}

func TestWebhookAllowsPlainHTTPForLANTargets(t *testing.T) {
	var gotAuth, gotBody string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		gotAuth, gotBody = r.Header.Get("Authorization"), string(data)
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(server.Close)
	if !strings.HasPrefix(server.URL, "http://") {
		t.Fatalf("test server must be plain HTTP, got %s", server.URL)
	}
	result, err := TestWebhook(t.Context(), Webhook{
		URL: server.URL + "/api?port=#{port}", Method: "POST", Body: `{"port":#{port}}`, BearerToken: "lan-token",
	}, ObservedMapping("tcp", netip.MustParseAddrPort("198.51.100.10:32000"), time.Now()))
	if err != nil || !result.OK {
		t.Fatalf("plain HTTP Webhook failed: %+v %v", result, err)
	}
	if gotAuth != "Bearer lan-token" || gotBody != `{"port":32000}` {
		t.Fatalf("unexpected request auth=%q body=%q", gotAuth, gotBody)
	}
}

func TestWebhookURLAndRetryLimits(t *testing.T) {
	for raw, want := range map[string]bool{
		"http://192.168.1.2:8080/x": true, "https://example.com/x": true,
		"ftp://example.com/x": false, "http://user:pw@example.com/": false, "https://example.com/#frag": false,
	} {
		if WebhookURL(raw) != want {
			t.Errorf("WebhookURL(%q) = %v, want %v", raw, !want, want)
		}
	}
	ok := Webhook{URL: "http://192.168.1.2/x", Method: "POST", Retries: 10}
	if err := ok.Normalize(); err != nil {
		t.Fatalf("10 retries must be accepted: %v", err)
	}
	tooMany := Webhook{URL: "http://192.168.1.2/x", Method: "POST", Retries: 11}
	if err := tooMany.Normalize(); err == nil {
		t.Fatal("11 retries must be rejected")
	}
}
