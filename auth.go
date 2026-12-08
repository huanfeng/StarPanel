package main

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"errors"
	"html/template"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	adminPasswordIterations = 600_000
	adminSessionLifetime    = 8 * time.Hour
	adminSessionLimit       = 64
	loginFormLifetime       = 10 * time.Minute
	loginRateWindow         = time.Minute
	loginRatePerAddress     = 6
	loginRateTotal          = 30
)

//go:embed login.html
var loginHTML string

var loginPage = template.Must(template.New("admin-access").Parse(loginHTML))
var adminUsernamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}$`)

type adminSession struct {
	csrf    string
	expires time.Time
}

type adminAuth struct {
	usernameHash [32]byte
	passwordHash [32]byte
	salt         [16]byte
	secureCookie bool
	workers      chan struct{}
	now          func() time.Time

	mu         sync.Mutex
	sessions   map[[32]byte]adminSession
	rateEnds   time.Time
	rateTotal  int
	rateByAddr map[string]int
}

func newAdminAuth(username, password string, secureCookie bool) (*adminAuth, error) {
	if !adminUsernamePattern.MatchString(username) {
		return nil, errors.New("EASYPANEL_ADMIN_USER must be 1–64 ASCII letters, digits, or ._@-, beginning with a letter or digit")
	}
	if len(password) > 1024 || !utf8.ValidString(password) || utf8.RuneCountInString(password) < 12 || strings.ContainsAny(password, "\x00\r\n") {
		return nil, errors.New("the EasyPanel admin password requires at least 12 characters and at most 1024 bytes without NUL or line breaks")
	}
	auth := &adminAuth{
		usernameHash: sha256.Sum256([]byte(username)),
		secureCookie: secureCookie,
		workers:      make(chan struct{}, 2),
		now:          time.Now,
		sessions:     make(map[[32]byte]adminSession),
	}
	rand.Read(auth.salt[:])
	derived, err := pbkdf2.Key(sha256.New, password, auth.salt[:], adminPasswordIterations, sha256.Size)
	if err != nil {
		return nil, err
	}
	auth.passwordHash = [32]byte(derived)
	return auth, nil
}

func (a *adminAuth) wrap(next http.Handler) http.Handler {
	protect := http.NewCrossOriginProtection()
	return protect.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if (r.URL.Path == "/favicon.ico" || r.URL.Path == "/console.css") && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			next.ServeHTTP(w, r)
			return
		}
		id, session, authenticated := a.session(r)
		if r.URL.Path == "/login" {
			switch r.Method {
			case http.MethodGet, http.MethodHead:
				if authenticated {
					http.Redirect(w, r, "/", http.StatusSeeOther)
					return
				}
				a.showLogin(w, http.StatusOK, "")
			case http.MethodPost:
				a.login(w, r)
			default:
				adminMethodNotAllowed(w)
			}
			return
		}
		if !authenticated {
			if strings.HasPrefix(r.URL.Path, "/api/") || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
				if strings.HasPrefix(r.URL.Path, "/api/") {
					writeRuleJSON(w, http.StatusUnauthorized, map[string]string{"error": "请先登录 EasyPanel"})
				} else {
					http.Error(w, "authentication required", http.StatusUnauthorized)
				}
				return
			}
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if r.URL.Path == "/logout" {
			a.logout(w, r, id, session)
			return
		}
		if r.URL.Path == "/api/session" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			w.Header().Set("Cache-Control", "no-store")
			writeRuleJSON(w, http.StatusOK, map[string]string{"csrf": session.csrf})
			return
		}
		next.ServeHTTP(w, r)
	}))
}

func adminMethodNotAllowed(w http.ResponseWriter) {
	w.Header().Set("Allow", "GET, HEAD, POST")
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

func parseAdminForm(w http.ResponseWriter, r *http.Request) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return false
	}
	return true
}

func (a *adminAuth) showLogin(w http.ResponseWriter, status int, message string) {
	csrf := rand.Text()
	a.setCookie(w, "login", csrf, loginFormLifetime)
	renderAccessForm(w, status, csrf, message, false)
}

func renderAccessForm(w http.ResponseWriter, status int, csrf, message string, logout bool) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = loginPage.Execute(w, struct {
		CSRF    string
		Message string
		Logout  bool
	}{csrf, message, logout})
}

func (a *adminAuth) login(w http.ResponseWriter, r *http.Request) {
	if !parseAdminForm(w, r) {
		return
	}
	formCookie, err := r.Cookie(a.cookieName("login"))
	if err != nil || formCookie.Value == "" || subtle.ConstantTimeCompare([]byte(formCookie.Value), []byte(r.PostForm.Get("csrf"))) != 1 {
		a.showLogin(w, http.StatusForbidden, "登录页面已失效，请重新登录。")
		return
	}
	select {
	case a.workers <- struct{}{}:
		defer func() { <-a.workers }()
	default:
		w.Header().Set("Retry-After", "2")
		a.showLogin(w, http.StatusTooManyRequests, "登录请求过多，请稍后再试。")
		return
	}
	if delay := a.limitLogin(r.RemoteAddr); delay > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(delay))
		a.showLogin(w, http.StatusTooManyRequests, "登录请求过多，请稍后再试。")
		return
	}
	username := sha256.Sum256([]byte(r.PostForm.Get("username")))
	password := r.PostForm.Get("password")
	if len(password) > 1024 {
		a.showLogin(w, http.StatusUnauthorized, "账号或密码错误。")
		return
	}
	derived, err := pbkdf2.Key(sha256.New, password, a.salt[:], adminPasswordIterations, sha256.Size)
	if err != nil || (subtle.ConstantTimeCompare(username[:], a.usernameHash[:])&subtle.ConstantTimeCompare(derived, a.passwordHash[:])) != 1 {
		a.showLogin(w, http.StatusUnauthorized, "账号或密码错误。")
		return
	}
	if id, _, authenticated := a.session(r); authenticated {
		a.removeSession(id)
	}
	a.setCookie(w, "session", a.createSession(), adminSessionLifetime)
	a.setCookie(w, "login", "", -1)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (a *adminAuth) limitLogin(remoteAddr string) int {
	address, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		address = remoteAddr
	}
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	if !now.Before(a.rateEnds) {
		a.rateEnds = now.Add(loginRateWindow)
		a.rateTotal = 0
		a.rateByAddr = make(map[string]int)
	}
	if a.rateTotal >= loginRateTotal || a.rateByAddr[address] >= loginRatePerAddress {
		return int((a.rateEnds.Sub(now) + time.Second - 1) / time.Second)
	}
	a.rateTotal++
	a.rateByAddr[address]++
	return 0
}

func (a *adminAuth) logout(w http.ResponseWriter, r *http.Request, id [32]byte, session adminSession) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		renderAccessForm(w, http.StatusOK, session.csrf, "", true)
	case http.MethodPost:
		if !parseAdminForm(w, r) {
			return
		}
		wantsJSON := strings.Contains(r.Header.Get("Accept"), "application/json")
		if subtle.ConstantTimeCompare([]byte(session.csrf), []byte(r.PostForm.Get("csrf"))) != 1 {
			if wantsJSON {
				writeRuleJSON(w, http.StatusForbidden, map[string]string{"error": "操作页面已失效，请刷新后重试。"})
				return
			}
			renderAccessForm(w, http.StatusForbidden, session.csrf, "操作页面已失效，请重新确认。", true)
			return
		}
		a.removeSession(id)
		a.setCookie(w, "session", "", -1)
		if wantsJSON {
			writeRuleJSON(w, http.StatusOK, map[string]string{"redirect": "/login"})
			return
		}
		http.Redirect(w, r, "/login", http.StatusSeeOther)
	default:
		adminMethodNotAllowed(w)
	}
}

func (a *adminAuth) createSession() string {
	value := rand.Text()
	hash := sha256.Sum256([]byte(value))
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	var oldestID [32]byte
	var oldest time.Time
	for id, candidate := range a.sessions {
		if !now.Before(candidate.expires) {
			delete(a.sessions, id)
		} else if oldest.IsZero() || candidate.expires.Before(oldest) {
			oldestID, oldest = id, candidate.expires
		}
	}
	if len(a.sessions) >= adminSessionLimit {
		delete(a.sessions, oldestID)
	}
	a.sessions[hash] = adminSession{csrf: rand.Text(), expires: now.Add(adminSessionLifetime)}
	return value
}

func (a *adminAuth) session(r *http.Request) ([32]byte, adminSession, bool) {
	cookie, err := r.Cookie(a.cookieName("session"))
	if err != nil || cookie.Value == "" {
		return [32]byte{}, adminSession{}, false
	}
	id := sha256.Sum256([]byte(cookie.Value))
	a.mu.Lock()
	defer a.mu.Unlock()
	session, ok := a.sessions[id]
	if !ok || !a.now().Before(session.expires) {
		delete(a.sessions, id)
		return [32]byte{}, adminSession{}, false
	}
	return id, session, true
}

func (a *adminAuth) removeSession(id [32]byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.sessions, id)
}

func (a *adminAuth) cookieName(kind string) string {
	name := "easypanel_" + kind
	if a.secureCookie {
		return "__Host-" + name
	}
	return name
}

func (a *adminAuth) setCookie(w http.ResponseWriter, kind, value string, lifetime time.Duration) {
	maxAge := int(lifetime / time.Second)
	if lifetime < 0 {
		maxAge = -1
	}
	http.SetCookie(w, &http.Cookie{
		Name:     a.cookieName(kind),
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		Secure:   a.secureCookie,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}
