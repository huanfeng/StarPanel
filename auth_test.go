package main

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestAdminLoginProtectsConsoleAndExpires(t *testing.T) {
	auth, err := newAdminAuth("operator", testPassword, true)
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
	auth, err := newAdminAuth("operator", testPassword, false)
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

const testPassword = "test password only"

func init() { sessionBindingIterations = 1000 }

type loginHarness struct {
	t       *testing.T
	auth    *adminAuth
	handler http.Handler
	now     *time.Time
}

func newLoginHarness(t *testing.T, storePath string, now *time.Time) *loginHarness {
	t.Helper()
	auth, err := newAdminAuth("operator", testPassword, false)
	if err != nil {
		t.Fatal(err)
	}
	auth.now = func() time.Time { return *now }
	auth.setSessionStore(storePath, testPassword)
	return &loginHarness{t: t, auth: auth, handler: auth.wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})), now: now}
}

func (h *loginHarness) do(method, path string, form url.Values, cookie *http.Cookie) *httptest.ResponseRecorder {
	h.t.Helper()
	r := httptest.NewRequest(method, "http://127.0.0.1"+path, strings.NewReader(form.Encode()))
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	h.handler.ServeHTTP(w, r)
	return w
}

// login 以 remember 表单值登录（空串表示不提交该字段），返回会话 Cookie。
func (h *loginHarness) login(remember string) *http.Cookie {
	h.t.Helper()
	h.auth.mu.Lock()
	h.auth.rateEnds = time.Time{} // 测试里多次登录，不受限速影响
	h.auth.mu.Unlock()
	page := h.do(http.MethodGet, "/login", nil, nil)
	login := page.Result().Cookies()[0]
	form := url.Values{"username": {"operator"}, "password": {"test password only"}, "csrf": {login.Value}}
	if remember != "" {
		form.Set("remember", remember)
	}
	response := h.do(http.MethodPost, "/login", form, login)
	if response.Code != http.StatusSeeOther {
		h.t.Fatalf("login returned %d", response.Code)
	}
	return response.Result().Cookies()[0]
}

func (h *loginHarness) authenticated(cookie *http.Cookie) bool {
	h.t.Helper()
	return h.do(http.MethodGet, "/api/rules", nil, cookie).Code == http.StatusNoContent
}

func TestAdminSessionLifetimeFollowsRememberChoice(t *testing.T) {
	now := time.Now()
	h := newLoginHarness(t, "", &now)
	for _, tc := range []struct {
		remember string
		want     time.Duration
	}{{"", adminSessionLifetime}, {"0", adminSessionLifetime}, {"true", adminSessionLifetime}, {"1", adminRememberLifetime}, {"on", adminRememberLifetime}} {
		cookie := h.login(tc.remember)
		if cookie.MaxAge != int(tc.want/time.Second) {
			t.Fatalf("remember=%q Max-Age %d, want %d", tc.remember, cookie.MaxAge, int(tc.want/time.Second))
		}
		h.auth.mu.Lock()
		got := h.auth.sessions[sha256.Sum256([]byte(cookie.Value))].expires.Sub(now)
		h.auth.mu.Unlock()
		if got != tc.want {
			t.Fatalf("remember=%q server lifetime %v, want %v", tc.remember, got, tc.want)
		}
	}
}

func TestAdminLoginAssetsAreServedWithoutLogin(t *testing.T) {
	now := time.Now()
	h := newLoginHarness(t, "", &now)
	if h.do(http.MethodGet, "/login.js", nil, nil).Code != http.StatusNoContent {
		t.Fatal("/login.js must pass through before login")
	}
	if h.do(http.MethodPost, "/login.js", url.Values{}, nil).Code != http.StatusUnauthorized {
		t.Fatal("only GET/HEAD of /login.js may bypass authentication")
	}
	body := h.do(http.MethodGet, "/login", nil, nil).Body.String()
	for _, want := range []string{`name="remember"`, `autocomplete="username"`, `autocomplete="current-password"`, `src="/login.js"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("login page lacks %s", want)
		}
	}
	if strings.Contains(body, `name="remember-username"`) {
		t.Fatal("the remember-username checkbox must not be submitted to the server")
	}
}

func TestPersistentSessionsSurviveRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json.sessions.json")
	now := time.Now()
	h := newLoginHarness(t, path, &now)
	plain := h.login("")
	kept := h.login("1")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("remembered session was not persisted: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
			t.Fatalf("session file mode %v, want 0600", info.Mode().Perm())
		}
	}
	text := string(data)
	hash := sha256.Sum256([]byte(kept.Value))
	if strings.Contains(text, kept.Value) || strings.Contains(text, plain.Value) || !strings.Contains(text, hex.EncodeToString(hash[:])) {
		t.Fatal("session file must hold only the token hash")
	}
	if strings.Contains(text, hex.EncodeToString(func() []byte { s := sha256.Sum256([]byte(plain.Value)); return s[:] }())) {
		t.Fatal("a normal 8h session must not be written to disk")
	}
	restarted := newLoginHarness(t, path, &now)
	if !restarted.authenticated(kept) {
		t.Fatal("remembered session must survive a restart")
	}
	if restarted.authenticated(plain) {
		t.Fatal("a normal session must not survive a restart")
	}
	info := restarted.do(http.MethodGet, "/api/session", nil, kept)
	var token struct{ CSRF string }
	if err := json.Unmarshal(info.Body.Bytes(), &token); err != nil || token.CSRF == "" {
		t.Fatalf("CSRF token was not restored: %q", info.Body.String())
	}
	logout := restarted.do(http.MethodPost, "/logout", url.Values{"csrf": {token.CSRF}}, kept)
	if logout.Code != http.StatusSeeOther {
		t.Fatalf("logout returned %d", logout.Code)
	}
	after, _ := os.ReadFile(path)
	if strings.Contains(string(after), hex.EncodeToString(hash[:])) {
		t.Fatal("logout must remove the session from the file")
	}
	if newLoginHarness(t, path, &now).authenticated(kept) {
		t.Fatal("logged-out session came back after restart")
	}
}

func TestPersistentSessionsDropExpiredOnLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sessions.json")
	now := time.Now()
	h := newLoginHarness(t, path, &now)
	old := h.login("1")
	now = now.Add(adminRememberLifetime / 2)
	fresh := h.login("1")
	now = now.Add(adminRememberLifetime/2 + time.Second)
	restarted := newLoginHarness(t, path, &now)
	if restarted.authenticated(old) {
		t.Fatal("expired session must be dropped on load")
	}
	if !restarted.authenticated(fresh) {
		t.Fatal("unexpired session must be kept")
	}
	data, _ := os.ReadFile(path)
	oldHash := sha256.Sum256([]byte(old.Value))
	if strings.Contains(string(data), hex.EncodeToString(oldHash[:])) {
		t.Fatal("expired session must be removed from the file on load")
	}
}

func TestPersistentSessionsAreCapped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sessions.json")
	now := time.Now()
	h := newLoginHarness(t, path, &now)
	// 直接创建会话而不是走完整登录：每次登录都要做 PBKDF2，反复登录会让测试慢几十秒，
	// 而这里要验证的只是持久化数量上限和淘汰顺序。
	var first *http.Cookie
	for i := range adminPersistLimit + 5 {
		now = now.Add(time.Second)
		value := h.auth.createSession(adminRememberLifetime)
		if i == 0 {
			first = &http.Cookie{Name: h.auth.cookieName("session"), Value: value}
		}
	}
	var stored persistedSessions
	data, _ := os.ReadFile(path)
	if err := json.Unmarshal(data, &stored); err != nil || len(stored.Sessions) != adminPersistLimit {
		t.Fatalf("stored %d sessions (%v), want %d", len(stored.Sessions), err, adminPersistLimit)
	}
	if h.authenticated(first) {
		t.Fatal("the oldest remembered session should have been evicted")
	}
}

func TestCorruptSessionFileDoesNotBlockStartup(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	for name, content := range map[string]string{
		"garbage.json": "\x00not json",
		"partial.json": `{"sessions":[{"id":"zz","csrf":"x","expires":"2999-01-01T00:00:00Z"},{"id":"` + strings.Repeat("ab", 32) + `","csrf":"","expires":"2999-01-01T00:00:00Z"}]}`,
	} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		h := newLoginHarness(t, path, &now)
		if len(h.auth.sessions) != 0 {
			t.Fatalf("%s: corrupt entries were loaded", name)
		}
		if !h.authenticated(h.login("1")) {
			t.Fatalf("%s: login must still work", name)
		}
	}
}

func newLoginHarnessAs(t *testing.T, user, password, storePath string, now *time.Time) *loginHarness {
	t.Helper()
	auth, err := newAdminAuth(user, password, false)
	if err != nil {
		t.Fatal(err)
	}
	auth.now = func() time.Time { return *now }
	auth.setSessionStore(storePath, password)
	return &loginHarness{t: t, auth: auth, handler: auth.wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})), now: now}
}

// 改了管理员密码或账号后，旧的“保持登录”会话必须失效，而不是继续有效 30 天。
func TestPersistentSessionsDoNotSurviveCredentialChange(t *testing.T) {
	for name, change := range map[string]struct{ user, password string }{
		"密码变更": {"operator", "a different password"},
		"账号变更": {"someone-else", testPassword},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "rules.json.sessions.json")
			now := time.Now()
			original := newLoginHarness(t, path, &now)
			kept := original.login("1")

			unchanged := newLoginHarnessAs(t, "operator", testPassword, path, &now)
			if !unchanged.authenticated(kept) {
				t.Fatal("same credentials: the remembered session must survive a restart")
			}
			changed := newLoginHarnessAs(t, change.user, change.password, path, &now)
			if changed.authenticated(kept) {
				t.Fatal("remembered session must be rejected after the credentials changed")
			}
			data, _ := os.ReadFile(path)
			var stored persistedSessions
			if err := json.Unmarshal(data, &stored); err != nil || len(stored.Sessions) != 0 {
				t.Fatalf("stale sessions must be wiped from the file: %v %s", err, data)
			}
			// 改回原凭据也不能让被丢弃的会话复活。
			if newLoginHarnessAs(t, "operator", testPassword, path, &now).authenticated(kept) {
				t.Fatal("a discarded session must not come back")
			}
		})
	}
}

// 没有凭据绑定的会话文件（例如被手工编辑或来自旧版本）不能被信任。
func TestSessionFileWithoutBindingIsDiscarded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json.sessions.json")
	now := time.Now()
	h := newLoginHarness(t, path, &now)
	kept := h.login("1")
	data, _ := os.ReadFile(path)
	var stored persistedSessions
	if err := json.Unmarshal(data, &stored); err != nil || len(stored.Sessions) != 1 {
		t.Fatalf("setup: %v %s", err, data)
	}
	stored.Binding = ""
	forged, _ := json.Marshal(stored)
	if err := os.WriteFile(path, forged, 0o600); err != nil {
		t.Fatal(err)
	}
	if newLoginHarness(t, path, &now).authenticated(kept) {
		t.Fatal("an unbound session file must not authenticate anyone")
	}
}

// 「退出所有设备」：普通会话和保持登录的会话都要失效，磁盘文件同步清空。
func TestLogoutAllRevokesEverySession(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json.sessions.json")
	now := time.Now()
	h := newLoginHarness(t, path, &now)
	current, other, plain := h.login("1"), h.login("1"), h.login("")
	var session struct {
		CSRF string `json:"csrf"`
	}
	if err := json.Unmarshal(h.do(http.MethodGet, "/api/session", nil, current).Body.Bytes(), &session); err != nil || session.CSRF == "" {
		t.Fatalf("no csrf: %v", err)
	}
	// 缺少 all=1 时只退出当前会话。
	only := h.login("1")
	var onlyCSRF struct {
		CSRF string `json:"csrf"`
	}
	_ = json.Unmarshal(h.do(http.MethodGet, "/api/session", nil, only).Body.Bytes(), &onlyCSRF)
	r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/logout", strings.NewReader(url.Values{"csrf": {onlyCSRF.CSRF}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Accept", "application/json")
	r.AddCookie(only)
	h.handler.ServeHTTP(httptest.NewRecorder(), r)
	if h.authenticated(only) || !h.authenticated(other) {
		t.Fatal("a plain logout must only end the current session")
	}

	form := url.Values{"csrf": {session.CSRF}, "all": {"1"}}
	r = httptest.NewRequest(http.MethodPost, "http://127.0.0.1/logout", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Accept", "application/json")
	r.AddCookie(current)
	w := httptest.NewRecorder()
	h.handler.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("logout all: %d %s", w.Code, w.Body)
	}
	for name, cookie := range map[string]*http.Cookie{"current": current, "other device": other, "plain": plain} {
		if h.authenticated(cookie) {
			t.Fatalf("%s must be logged out", name)
		}
	}
	data, _ := os.ReadFile(path)
	var stored persistedSessions
	if err := json.Unmarshal(data, &stored); err != nil || len(stored.Sessions) != 0 {
		t.Fatalf("the session file must be emptied: %v %s", err, data)
	}
}

// 会话文件本身不能成为密码猜测的验证器：绑定值依赖单独存放的随机安装密钥。
func TestSessionFileAloneCannotVerifyPasswordGuesses(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rules.json.sessions.json")
	now := time.Now()
	h := newLoginHarness(t, path, &now)
	h.login("1")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var stored persistedSessions
	if err := json.Unmarshal(data, &stored); err != nil || stored.Binding == "" {
		t.Fatalf("binding missing: %v %s", err, data)
	}
	if strings.Contains(string(data), "salt") {
		t.Fatalf("the session file must not carry a salt that makes guesses verifiable: %s", data)
	}
	// 攻击者只有会话文件：用任何已知材料（空密钥、账号哈希、猜测的密码派生值）都算不出绑定值。
	guessKey, err := pbkdf2.Key(sha256.New, testPassword, append([]byte("easypanel-session-binding-v1\x00"), h.auth.usernameHash[:]...), sessionBindingIterations, sha256.Size)
	if err != nil {
		t.Fatal(err)
	}
	for _, macKey := range [][]byte{nil, {}, h.auth.usernameHash[:], []byte("0123456789abcdef")} {
		mac := hmac.New(sha256.New, macKey)
		mac.Write(guessKey)
		if hex.EncodeToString(mac.Sum(nil)) == stored.Binding {
			t.Fatal("the binding must not be reproducible without the installation key")
		}
	}
	keyPath := filepath.Join(dir, "rules.json.sessions.key")
	keyData, err := os.ReadFile(keyPath)
	if err != nil || len(strings.TrimSpace(string(keyData))) != 64 {
		t.Fatalf("the installation key must be a separate 32-byte hex file: %v %q", err, keyData)
	}
	if runtime.GOOS != "windows" {
		if info, _ := os.Stat(keyPath); info.Mode().Perm() != 0o600 {
			t.Fatalf("installation key mode %v, want 0600", info.Mode().Perm())
		}
	}
}

// 安装密钥丢失或损坏后，绑定无法验证：持久化会话必须被丢弃，而不是被信任。
func TestSessionsDroppedWhenInstallationKeyIsLostOrCorrupt(t *testing.T) {
	for name, tamper := range map[string]func(string){
		"密钥文件被删除": func(p string) { _ = os.Remove(p) },
		"密钥文件损坏":  func(p string) { _ = os.WriteFile(p, []byte("not hex"), 0o600) },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "rules.json.sessions.json")
			now := time.Now()
			kept := newLoginHarness(t, path, &now).login("1")
			tamper(filepath.Join(dir, "rules.json.sessions.key"))
			if newLoginHarness(t, path, &now).authenticated(kept) {
				t.Fatal("a session must not survive the loss of the installation key")
			}
		})
	}
}

// 无法准备安装密钥时，宁可停用“保持登录”的持久化，也不能降级成没有绑定的会话文件。
func TestPersistenceDisabledWhenInstallationKeyUnavailable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rules.json.sessions.json")
	// 用同名目录占住密钥文件的位置，使读取失败且无法创建。
	if err := os.Mkdir(filepath.Join(dir, "rules.json.sessions.key"), 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	h := newLoginHarness(t, path, &now)
	cookie := h.login("1")
	if !h.authenticated(cookie) {
		t.Fatal("the session must still work in memory")
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("nothing may be persisted without an installation key")
	}
	if newLoginHarness(t, path, &now).authenticated(cookie) {
		t.Fatal("without persistence the session cannot survive a restart")
	}
}
