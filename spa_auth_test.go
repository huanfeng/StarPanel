package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// doJSON 模拟新版前端的请求：Accept: application/json。
func (h *loginHarness) doJSON(method, path string, form url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	h.t.Helper()
	r := httptest.NewRequest(method, "http://127.0.0.1"+path, strings.NewReader(form.Encode()))
	r.Header.Set("Accept", "application/json")
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	h.handler.ServeHTTP(w, r)
	return w
}

func jsonBody(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatalf("response is not JSON (%d): %q", w.Code, w.Body.String())
	}
	return v
}

func TestSPALoginFlowUsesJSON(t *testing.T) {
	now := time.Now()
	h := newLoginHarness(t, "", &now)

	start := h.doJSON(http.MethodGet, "/api/login", nil)
	body := jsonBody(t, start)
	if start.Code != http.StatusOK || body["authenticated"] != false || body["csrf"] == "" {
		t.Fatalf("GET /api/login = %d %v", start.Code, body)
	}
	loginCookie := start.Result().Cookies()[0]
	csrf := body["csrf"].(string)
	if loginCookie.Value != csrf {
		t.Fatal("login CSRF cookie must match the returned token")
	}

	wrong := h.doJSON(http.MethodPost, "/login", url.Values{"username": {"operator"}, "password": {"nope"}, "csrf": {csrf}}, loginCookie)
	if wrong.Code != http.StatusUnauthorized || jsonBody(t, wrong)["error"] != "账号或密码错误。" {
		t.Fatalf("wrong password = %d %q", wrong.Code, wrong.Body.String())
	}
	stale := h.doJSON(http.MethodPost, "/login", url.Values{"username": {"operator"}, "password": {testPassword}, "csrf": {"other"}}, loginCookie)
	if stale.Code != http.StatusForbidden || jsonBody(t, stale)["error"] == nil {
		t.Fatalf("mismatched CSRF = %d %q", stale.Code, stale.Body.String())
	}

	ok := h.doJSON(http.MethodPost, "/login", url.Values{"username": {"operator"}, "password": {testPassword}, "csrf": {csrf}, "remember": {"1"}}, loginCookie)
	if ok.Code != http.StatusOK || jsonBody(t, ok)["ok"] != true {
		t.Fatalf("login = %d %q", ok.Code, ok.Body.String())
	}
	var session *http.Cookie
	for _, c := range ok.Result().Cookies() {
		if strings.HasSuffix(c.Name, "_session") {
			session = c
		}
	}
	if session == nil || session.MaxAge != int(adminRememberLifetime/time.Second) {
		t.Fatalf("session cookie %+v", session)
	}

	info := h.doJSON(http.MethodGet, "/api/session", nil, session)
	got := jsonBody(t, info)
	if got["username"] != "operator" || got["csrf"] == "" {
		t.Fatalf("/api/session = %v", got)
	}
	out := h.doJSON(http.MethodPost, "/logout", url.Values{"csrf": {got["csrf"].(string)}}, session)
	if out.Code != http.StatusOK || h.authenticated(session) {
		t.Fatalf("logout = %d, still authenticated %v", out.Code, h.authenticated(session))
	}
}

func TestSPAStaticFilesNeedNoLoginButDataDoes(t *testing.T) {
	now := time.Now()
	h := newLoginHarness(t, "", &now)
	for _, p := range []string{"/login", "/favicon.ico", "/favicon.svg", "/theme-init.js"} {
		if code := h.do(http.MethodGet, p, nil, nil).Code; code != http.StatusNoContent {
			t.Fatalf("GET %s before login = %d, want pass-through", p, code)
		}
	}
	if code := h.do(http.MethodPost, "/favicon.svg", url.Values{}, nil).Code; code != http.StatusUnauthorized {
		t.Fatalf("POST /favicon.svg before login = %d", code)
	}
	if code := h.doJSON(http.MethodGet, "/api/session", nil).Code; code != http.StatusUnauthorized {
		t.Fatalf("/api/session before login = %d", code)
	}
	// 页面路径（前端路由）未登录时直接转到登录页，不先加载前端再跳转
	for _, p := range []string{"/", "/traversal", "/assets/missing.js", "/../index.html"} {
		w := h.do(http.MethodGet, p, nil, nil)
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" {
			t.Fatalf("GET %s before login = %d %q, want redirect to /login", p, w.Code, w.Header().Get("Location"))
		}
	}
}

func TestSPAHandlerFallsBackToIndex(t *testing.T) {
	h := spaHandler()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/settings", nil))
	// 未构建前端时提示构建；已构建时返回 index.html
	if w.Code != http.StatusOK && w.Code != http.StatusNotFound {
		t.Fatalf("/settings = %d", w.Code)
	}
	if w.Code == http.StatusOK && (!strings.Contains(w.Body.String(), `<div id="root">`) || w.Header().Get("Cache-Control") != "no-cache") {
		t.Fatal("client routes must be served a revalidated index.html")
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/unknown", nil))
	if w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), `"error"`) {
		t.Fatalf("unknown API = %d %q, want JSON 404", w.Code, w.Body.String())
	}
}
