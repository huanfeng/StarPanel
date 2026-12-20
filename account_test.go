package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func (h *loginHarness) loginAs(user, password string) (int, *http.Cookie) {
	h.t.Helper()
	h.auth.mu.Lock()
	h.auth.rateEnds = time.Time{}
	h.auth.mu.Unlock()
	page := h.do(http.MethodGet, "/api/login", nil, nil)
	login := page.Result().Cookies()[0]
	response := h.do(http.MethodPost, "/login", url.Values{"username": {user}, "password": {password}, "csrf": {login.Value}, "remember": {"1"}}, login)
	if response.Code != http.StatusSeeOther {
		return response.Code, nil
	}
	return response.Code, response.Result().Cookies()[0]
}

func (h *loginHarness) sessionCSRF(cookie *http.Cookie) string {
	h.t.Helper()
	var body struct{ CSRF string }
	if err := json.NewDecoder(h.do(http.MethodGet, "/api/session", nil, cookie).Body).Decode(&body); err != nil || body.CSRF == "" {
		h.t.Fatalf("session csrf: %v", err)
	}
	return body.CSRF
}

func (h *loginHarness) changeAccount(cookie *http.Cookie, fields url.Values) (int, *http.Cookie, string) {
	h.t.Helper()
	h.auth.mu.Lock()
	h.auth.rateEnds = time.Time{}
	h.auth.mu.Unlock()
	body, _ := json.Marshal(map[string]string{"username": fields.Get("username"), "new_password": fields.Get("new_password"), "current_password": fields.Get("current_password")})
	r := httptest.NewRequest(http.MethodPut, "http://127.0.0.1/api/account", strings.NewReader(string(body)))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSRF-Token", h.sessionCSRF(cookie))
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.handler.ServeHTTP(w, r)
	var next *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == h.auth.cookieName("session") {
			next = c
		}
	}
	return w.Code, next, w.Body.String()
}

func TestAccountChangeTakesEffectImmediatelyAndSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	store := filepath.Join(dir, "rules.json.sessions.json")
	credPath := filepath.Join(dir, "rules.json.admin.json")
	now := time.Now()
	h := newLoginHarness(t, store, &now)
	h.auth.credPath = credPath
	mine := h.login("1")
	other := h.login("1")

	// 当前密码错误：拒绝，且不写文件。
	code, _, body := h.changeAccount(mine, url.Values{"username": {"admin"}, "new_password": {"abc123"}, "confirm_password": {"abc123"}, "current_password": {"wrong password"}})
	if code != http.StatusBadRequest || !strings.Contains(body, "当前密码不正确") {
		t.Fatalf("wrong current password: %d %s", code, body)
	}
	if _, err := os.Stat(credPath); !os.IsNotExist(err) {
		t.Fatal("credentials must not be written when the current password is wrong")
	}
	// 太短的新密码。
	if code, _, _ := h.changeAccount(mine, url.Values{"username": {"admin"}, "new_password": {"abc"}, "confirm_password": {"abc"}, "current_password": {testPassword}}); code != http.StatusBadRequest {
		t.Fatalf("short password: %d", code)
	}

	code, renewed, _ := h.changeAccount(mine, url.Values{"username": {"admin"}, "new_password": {"abc123"}, "current_password": {testPassword}})
	if code != http.StatusOK || renewed == nil {
		t.Fatalf("change: %d %v", code, renewed)
	}
	if !h.authenticated(renewed) {
		t.Fatal("the browser that made the change must stay logged in")
	}
	if h.authenticated(mine) || h.authenticated(other) {
		t.Fatal("every previous session must be revoked")
	}
	if code, _ := h.loginAs("operator", testPassword); code != http.StatusUnauthorized {
		t.Fatalf("old credentials must stop working, got %d", code)
	}
	if code, _ := h.loginAs("admin", "abc123"); code != http.StatusSeeOther {
		t.Fatalf("new credentials must work at once, got %d", code)
	}
	data, err := os.ReadFile(credPath)
	if err != nil || strings.Contains(string(data), "abc123") {
		t.Fatalf("credentials file must exist and hold no plaintext: %v %s", err, data)
	}

	// 重启：即使环境变量仍是旧账号，也以网页保存的凭据为准，且“保持登录”的会话仍然有效。
	t.Setenv("STARPANEL_ADMIN_USER", "operator")
	t.Setenv("STARPANEL_ADMIN_PASSWORD", testPassword)
	auth, password, err := loadAdminAuth(credPath, false)
	if err != nil || password != "" || auth.currentUsername() != "admin" {
		t.Fatalf("reload: %v %q", err, password)
	}
	auth.now = func() time.Time { return now }
	auth.setSessionStore(store, password)
	restarted := &loginHarness{t: t, auth: auth, handler: auth.wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})), now: &now}
	if !restarted.authenticated(renewed) {
		t.Fatal("the remembered session must survive a restart after the change")
	}
	if code, _ := restarted.loginAs("admin", "abc123"); code != http.StatusSeeOther {
		t.Fatalf("saved credentials must work after restart, got %d", code)
	}

	// 只改账号、密码留空：密码保持不变。
	code, renewed, _ = restarted.changeAccount(renewed, url.Values{"username": {"home"}, "current_password": {"abc123"}})
	if code != http.StatusOK {
		t.Fatalf("username-only change: %d", code)
	}
	if code, _ := restarted.loginAs("home", "abc123"); code != http.StatusSeeOther {
		t.Fatalf("password must be kept when left blank, got %d", code)
	}
	// 什么都没改。
	if code, _, _ := restarted.changeAccount(renewed, url.Values{"username": {"home"}, "current_password": {"abc123"}}); code != http.StatusBadRequest {
		t.Fatalf("no-op change: %d", code)
	}

	// 删除凭据文件后重启，恢复为环境变量里的初始账号。
	if err := os.Remove(credPath); err != nil {
		t.Fatal(err)
	}
	auth, password, err = loadAdminAuth(credPath, false)
	if err != nil || password != testPassword || auth.currentUsername() != "operator" {
		t.Fatalf("fallback to environment: %v", err)
	}
}

func TestAccountAPIRequiresLoginAndCSRF(t *testing.T) {
	now := time.Now()
	h := newLoginHarness(t, "", &now)
	h.auth.credPath = filepath.Join(t.TempDir(), "admin.json")
	if code := h.do(http.MethodGet, "/api/account", nil, nil).Code; code != http.StatusUnauthorized {
		t.Fatalf("anonymous GET must be rejected, got %d", code)
	}
	cookie := h.login("")
	info := h.do(http.MethodGet, "/api/account", nil, cookie)
	if info.Code != http.StatusOK || !strings.Contains(info.Body.String(), `"username":"operator"`) || !strings.Contains(info.Body.String(), `"editable":true`) {
		t.Fatalf("account info: %d %s", info.Code, info.Body.String())
	}
	r := httptest.NewRequest(http.MethodPut, "http://127.0.0.1/api/account", strings.NewReader(`{"username":"x","current_password":"test password only"}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSRF-Token", "forged")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.handler.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("forged csrf must be rejected, got %d", w.Code)
	}
	// 旧地址跳到设置页的账号标签。
	if got := h.do(http.MethodGet, "/account", nil, cookie); got.Code != http.StatusSeeOther || got.Header().Get("Location") != "/settings?tab=account" {
		t.Fatalf("legacy /account: %d %s", got.Code, got.Header().Get("Location"))
	}
}
