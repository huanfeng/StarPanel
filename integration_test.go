package main

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"easypanel/internal/rules"
)

func TestRuleIntegrationRequiresBearerAndReturnsOnlyScopedEndpoint(t *testing.T) {
	const mapping = "198.51.100.99:30001"
	const token = "test-token-0123456789abcdefghijklmnopqrstuvwxyz"
	observer := testUDPSTUN(t, mapping)
	app := newRuleWebTestApp(t, rules.Options{
		Path: filepath.Join(t.TempDir(), "rules.json"), Admin: netip.MustParseAddrPort("127.0.0.1:8789"),
	})
	rule := rules.Rule{Name: "CC Remote", Mode: "stun", Protocol: "udp", Listen: "127.0.0.1:0",
		Target: "127.0.0.1:5353", Enabled: true, STUNServers: []string{observer}, Interval: 300}
	view, err := app.rules.Create(rule)
	if err != nil {
		t.Fatal(err)
	}
	app.integration = &ruleIntegration{ruleID: view.Rule.ID, tokenDigest: sha256.Sum256([]byte(token))}
	app.adminAuth, err = newAdminAuth("test-admin", "only-a-test-password", false)
	if err != nil {
		t.Fatal(err)
	}
	handler := app.routes()
	path := "/api/v1/rules/" + view.Rule.ID + "/endpoint"
	request := func(method, path, auth string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "http://"+app.host+path, nil)
		r.Header.Set("Authorization", auth)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	for _, check := range []struct {
		method, path, auth string
		status             int
	}{
		{http.MethodGet, path, "", http.StatusUnauthorized},
		{http.MethodGet, path + "?token=" + token, "", http.StatusUnauthorized},
		{http.MethodGet, path, "Basic " + token, http.StatusUnauthorized},
		{http.MethodGet, "/api/v1/rules/" + strings.Repeat("0", 24) + "/endpoint", "Bearer " + token, http.StatusNotFound},
		{http.MethodGet, "/api/rules", "Bearer " + token, http.StatusUnauthorized},
		{http.MethodPost, path, "Bearer " + token, http.StatusMethodNotAllowed},
	} {
		assertRuleWebStatus(t, request(check.method, check.path, check.auth), check.status)
	}
	read := func() ruleEndpoint {
		w := request(http.MethodGet, path, "Bearer "+token)
		assertRuleWebStatus(t, w, http.StatusOK)
		var result ruleEndpoint
		decoder := json.NewDecoder(w.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	var result ruleEndpoint
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		result = read()
		if result.Endpoint == mapping {
			break
		}
	}
	if result.Endpoint != mapping || result.RuleID != view.Rule.ID || result.State != "observed" || !result.Enabled || result.PublicVerified || result.CheckedAt.IsZero() || result.Protocol != "udp" {
		t.Fatalf("unexpected observed mapping: %+v", result)
	}
	if _, err := app.rules.SetEnabled(view.Rule.ID, false); err != nil {
		t.Fatal(err)
	}
	if result := read(); result.Enabled || result.PublicVerified || result.Endpoint != "" {
		t.Fatalf("disabled rule exposed a mapping: %+v", result)
	}
}

// 非回环监听必须使用 TLS：没有提供证书时自动生成自签名证书，而不是退回明文 HTTP 或拒绝启动。
func TestManagementGeneratesSelfSignedTLSOutsideLoopback(t *testing.T) {
	t.Setenv("EASYPANEL_ADMIN_USER", "admin")
	t.Setenv("EASYPANEL_ADMIN_PASSWORD", "a-long-enough-password")
	rulesFile := filepath.Join(t.TempDir(), "rules.json")
	// 192.0.2.1 属于 TEST-NET，本机无法绑定，因此启动会在监听阶段失败；
	// 这里只关心 TLS 校验已通过并且证书已准备好。
	err := runWeb(t.Context(), []string{"-listen", "192.0.2.1:8789", "-rules-file", rulesFile})
	if err != nil && (strings.Contains(err.Error(), "-tls-cert") || strings.Contains(err.Error(), "self-signed")) {
		t.Fatalf("non-loopback without a certificate must fall back to a self-signed one, got %v", err)
	}
	for _, name := range []string{"cert.pem", "key.pem"} {
		if _, statErr := os.Stat(filepath.Join(rulesFile+".tls", name)); statErr != nil {
			t.Fatalf("expected generated %s: %v (runWeb error: %v)", name, statErr, err)
		}
	}
}

func TestManagementRejectsHalfConfiguredTLS(t *testing.T) {
	err := runWeb(t.Context(), []string{"-listen", "127.0.0.1:8789", "-tls-cert", "only-cert.pem"})
	if err == nil || !strings.Contains(err.Error(), "together") {
		t.Fatalf("expected -tls-cert without -tls-key to be rejected, got %v", err)
	}
}
