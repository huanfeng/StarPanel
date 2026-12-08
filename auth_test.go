package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestAdminLoginProtectsConsoleAndExpires(t *testing.T) {
	auth, err := newAdminAuth("operator", "test password only", true)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	auth.now = func() time.Time { return now }
	handler := auth.wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	request := func(method, path string, form url.Values, cookie *http.Cookie, fetchSite string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "https://panel.example.test"+path, strings.NewReader(form.Encode()))
		if form != nil {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		if fetchSite != "" {
			r.Header.Set("Sec-Fetch-Site", fetchSite)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	expect := func(response *httptest.ResponseRecorder, status int) {
		t.Helper()
		if response.Code != status {
			t.Fatalf("got status %d, want %d", response.Code, status)
		}
	}
	csrf := func(response *httptest.ResponseRecorder) string {
		t.Helper()
		match := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(response.Body.String())
		if match == nil {
			t.Fatal("missing form token")
		}
		return match[1]
	}
	page := request(http.MethodGet, "/", nil, nil, "")
	expect(page, http.StatusSeeOther)
	if page.Header().Get("Location") != "/login" {
		t.Fatal("unauthenticated page must lead to login")
	}
	expect(request(http.MethodGet, "/api/rules", nil, nil, ""), http.StatusUnauthorized)
	expect(request(http.MethodGet, "/favicon.ico", nil, nil, ""), http.StatusNoContent)
	expect(request(http.MethodGet, "/console.css", nil, nil, ""), http.StatusNoContent)
	form := url.Values{"username": {"operator"}, "password": {"test password only"}}
	expect(request(http.MethodPost, "/login", form, nil, "same-origin"), http.StatusForbidden)
	login := func() *http.Cookie {
		t.Helper()
		page := request(http.MethodGet, "/login", nil, nil, "")
		expect(page, http.StatusOK)
		form.Set("csrf", csrf(page))
		cookie := page.Result().Cookies()[0]
		expect(request(http.MethodPost, "/login", form, cookie, "cross-site"), http.StatusForbidden)
		page = request(http.MethodPost, "/login", form, cookie, "same-origin")
		expect(page, http.StatusSeeOther)
		session := page.Result().Cookies()[0]
		if !session.HttpOnly || !session.Secure || session.SameSite != http.SameSiteStrictMode || session.Name != "__Host-easypanel_session" || session.Path != "/" || session.MaxAge != int(adminSessionLifetime/time.Second) {
			t.Fatal("session cookie is missing its security attributes")
		}
		return session
	}
	session := login()
	expect(request(http.MethodGet, "/api/rules", nil, session, "same-origin"), http.StatusNoContent)
	confirmation := request(http.MethodGet, "/logout", nil, session, "same-origin")
	expect(confirmation, http.StatusOK)
	expect(request(http.MethodGet, "/", nil, session, "same-origin"), http.StatusNoContent)
	expect(request(http.MethodPost, "/logout", url.Values{"csrf": {"wrong"}}, session, "same-origin"), http.StatusForbidden)
	logout := url.Values{"csrf": {csrf(confirmation)}}
	expect(request(http.MethodPost, "/logout", logout, session, "same-origin"), http.StatusSeeOther)
	expect(request(http.MethodGet, "/api/rules", nil, session, "same-origin"), http.StatusUnauthorized)
	session = login()
	expect(request(http.MethodGet, "/api/session", nil, nil, ""), http.StatusUnauthorized)
	info := request(http.MethodGet, "/api/session", nil, session, "same-origin")
	expect(info, http.StatusOK)
	if info.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("session info must not be cached")
	}
	var token struct{ CSRF string }
	if err := json.Unmarshal(info.Body.Bytes(), &token); err != nil || token.CSRF == "" {
		t.Fatalf("bad session info %q: %v", info.Body.String(), err)
	}
	jsonLogout := func(token string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "https://panel.example.test/logout", strings.NewReader(url.Values{"csrf": {token}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Accept", "application/json")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.AddCookie(session)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	failed := jsonLogout("wrong")
	expect(failed, http.StatusForbidden)
	if !strings.Contains(failed.Body.String(), `"error"`) {
		t.Fatalf("CSRF failure must return JSON error, got %q", failed.Body.String())
	}
	expect(request(http.MethodGet, "/api/rules", nil, session, "same-origin"), http.StatusNoContent)
	done := jsonLogout(token.CSRF)
	expect(done, http.StatusOK)
	if !strings.Contains(done.Body.String(), `"redirect":"/login"`) {
		t.Fatalf("unexpected logout body %q", done.Body.String())
	}
	expect(request(http.MethodGet, "/api/rules", nil, session, "same-origin"), http.StatusUnauthorized)
	session = login()
	now = now.Add(adminSessionLifetime)
	expect(request(http.MethodGet, "/api/rules", nil, session, "same-origin"), http.StatusUnauthorized)
}

func TestAdminLoginLimitsFailedAttempts(t *testing.T) {
	auth, err := newAdminAuth("operator", "test password only", false)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	auth.now = func() time.Time { return now }
	handler := auth.wrap(http.NotFoundHandler())
	get := httptest.NewRecorder()
	handler.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/login", nil))
	cookie := get.Result().Cookies()[0]
	if cookie.Secure {
		t.Fatal("local HTTP login cookie unexpectedly marked Secure")
	}
	attempt := func() *httptest.ResponseRecorder {
		t.Helper()
		form := url.Values{"username": {"operator"}, "password": {"wrong"}, "csrf": {cookie.Value}}
		r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/login", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	for range loginRatePerAddress {
		if response := attempt(); response.Code != http.StatusUnauthorized {
			t.Fatalf("wrong password returned %d, want 401", response.Code)
		}
	}
	if response := attempt(); response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") != "60" {
		t.Fatalf("rate limit returned status %d and Retry-After %q", response.Code, response.Header().Get("Retry-After"))
	}
	now = now.Add(loginRateWindow)
	if response := attempt(); response.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password after rate window returned %d, want 401", response.Code)
	}
}
