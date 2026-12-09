package main

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html/template"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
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
	adminRememberLifetime   = 30 * 24 * time.Hour
	adminPersistLimit       = 32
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
	csrf       string
	expires    time.Time
	persistent bool
}

// persistedSession 是落盘格式：只保存会话令牌的 SHA-256 哈希，绝不保存令牌明文。
type persistedSession struct {
	ID      string    `json:"id"`
	CSRF    string    `json:"csrf"`
	Expires time.Time `json:"expires"`
}

type persistedSessions struct {
	// Binding 把会话文件绑定到当前的管理员账号和密码：
	// Binding = HMAC-SHA256(安装密钥, 凭据密钥)，其中安装密钥是单独存放的随机密钥（见
	// loadOrCreateSessionKey），**不在本文件里**。因此只拿到本文件的人无法验证任何密码猜测；
	// 账号或密码变更后绑定不再匹配，加载时会丢弃全部持久化会话。
	Binding  string             `json:"binding"`
	Sessions []persistedSession `json:"sessions"`
}

type adminAuth struct {
	usernameHash [32]byte
	passwordHash [32]byte
	salt         [16]byte
	credKey      [32]byte // 由账号与密码派生的稳定密钥，仅用于绑定会话文件
	storeKey     [32]byte // 随机安装密钥，只存放在会话文件之外的单独文件里
	secureCookie bool
	workers      chan struct{}
	now          func() time.Time

	mu         sync.Mutex
	sessions   map[[32]byte]adminSession
	storePath  string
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

// setSessionStore 启用“保持登录”会话的磁盘持久化。path 为空则保持纯内存行为。
// 启动时加载文件并丢弃过期或损坏的条目；文件整体损坏时忽略并从空开始，不阻止启动。
func (a *adminAuth) setSessionStore(path, password string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.storePath = path
	if path == "" {
		return
	}
	// 密码只在此处用于派生绑定密钥，不会保存。盐取账号哈希，所以账号或密码任一变化密钥都会变。
	if key, err := pbkdf2.Key(sha256.New, password, append([]byte("easypanel-session-binding-v1\x00"), a.usernameHash[:]...), sessionBindingIterations, sha256.Size); err == nil {
		a.credKey = [32]byte(key)
	}
	key, err := loadOrCreateSessionKey(strings.TrimSuffix(path, ".json") + ".key")
	if err != nil {
		// 没有安装密钥就无法把会话绑定到凭据：宁可停用“保持登录”的持久化，也不降级成无绑定。
		log.Printf("无法准备会话绑定密钥，已停用“保持登录”的持久化: %v", err)
		a.storePath = ""
		return
	}
	a.storeKey = key
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var stored persistedSessions
	if json.Unmarshal(data, &stored) != nil {
		return
	}
	if !a.bindingMatches(stored) {
		// 凭据已变更（或旧文件没有绑定）：丢弃所有持久化会话并改写文件。
		a.persistLocked()
		return
	}
	now := a.now()
	dropped := false
	for _, item := range stored.Sessions {
		raw, err := hex.DecodeString(item.ID)
		if err != nil || len(raw) != sha256.Size || item.CSRF == "" || !now.Before(item.Expires) {
			dropped = true
			continue
		}
		a.sessions[[32]byte(raw)] = adminSession{csrf: item.CSRF, expires: item.Expires, persistent: true}
	}
	if a.trimPersistentLocked() || dropped {
		a.persistLocked()
	}
}

// trimPersistentLocked 把持久会话数量限制在 adminPersistLimit，淘汰最早到期的；返回是否有淘汰。
func (a *adminAuth) trimPersistentLocked() bool {
	trimmed := false
	for {
		var oldestID [32]byte
		var oldest time.Time
		count := 0
		for id, s := range a.sessions {
			if !s.persistent {
				continue
			}
			count++
			if oldest.IsZero() || s.expires.Before(oldest) {
				oldestID, oldest = id, s.expires
			}
		}
		if count <= adminPersistLimit {
			return trimmed
		}
		delete(a.sessions, oldestID)
		trimmed = true
	}
}

// persistLocked 把当前所有持久会话原子写入磁盘（0600）。调用方须持有 a.mu。
// sessionBindingIterations 是会话文件绑定密钥的 PBKDF2 迭代次数，与登录校验同等成本；测试里调低以加快速度。
var sessionBindingIterations = adminPasswordIterations

func (a *adminAuth) binding() string {
	mac := hmac.New(sha256.New, a.storeKey[:])
	mac.Write(a.credKey[:])
	return hex.EncodeToString(mac.Sum(nil))
}

// loadOrCreateSessionKey 读取（不存在则随机生成）会话绑定用的安装密钥，权限 0600。
// 它与会话文件分开存放：单独拿到会话文件无法用来验证密码猜测。
func loadOrCreateSessionKey(path string) ([32]byte, error) {
	var key [32]byte
	if data, err := os.ReadFile(path); err == nil {
		raw, decodeErr := hex.DecodeString(strings.TrimSpace(string(data)))
		if decodeErr == nil && len(raw) == len(key) {
			return [32]byte(raw), nil
		}
		// 损坏的密钥文件：重新生成（旧绑定随之失效，持久化会话会被丢弃）。
	} else if !errors.Is(err, os.ErrNotExist) {
		return key, err
	}
	if _, err := rand.Read(key[:]); err != nil {
		return key, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return key, err
	}
	return key, writeAtomic(path, []byte(hex.EncodeToString(key[:])+"\n"), 0o600)
}

func (a *adminAuth) bindingMatches(stored persistedSessions) bool {
	return hmac.Equal([]byte(stored.Binding), []byte(a.binding()))
}

func (a *adminAuth) persistLocked() {
	if a.storePath == "" {
		return
	}
	var stored persistedSessions
	stored.Binding = a.binding()
	stored.Sessions = []persistedSession{}
	for id, s := range a.sessions {
		if s.persistent {
			stored.Sessions = append(stored.Sessions, persistedSession{ID: hex.EncodeToString(id[:]), CSRF: s.csrf, Expires: s.expires})
		}
	}
	slices.SortFunc(stored.Sessions, func(x, y persistedSession) int { return strings.Compare(x.ID, y.ID) })
	data, err := json.Marshal(stored)
	if err != nil {
		return
	}
	if os.MkdirAll(filepath.Dir(a.storePath), 0o700) != nil {
		return
	}
	_ = writeAtomic(a.storePath, data, 0o600)
}

func (a *adminAuth) wrap(next http.Handler) http.Handler {
	protect := http.NewCrossOriginProtection()
	return protect.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if (r.URL.Path == "/favicon.ico" || r.URL.Path == "/console.css" || r.URL.Path == "/login.js") && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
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
	lifetime := adminSessionLifetime
	remember := r.PostForm.Get("remember")
	if remember == "1" || remember == "on" {
		lifetime = adminRememberLifetime
	}
	a.setCookie(w, "session", a.createSession(lifetime), lifetime)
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
		if r.PostForm.Get("all") == "1" {
			a.removeAllSessions()
		} else {
			a.removeSession(id)
		}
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

func (a *adminAuth) createSession(lifetime time.Duration) string {
	value := rand.Text()
	hash := sha256.Sum256([]byte(value))
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	var oldestID [32]byte
	var oldest time.Time
	changed := false
	for id, candidate := range a.sessions {
		if !now.Before(candidate.expires) {
			delete(a.sessions, id)
			changed = changed || candidate.persistent
		} else if oldest.IsZero() || candidate.expires.Before(oldest) {
			oldestID, oldest = id, candidate.expires
		}
	}
	if len(a.sessions) >= adminSessionLimit {
		changed = changed || a.sessions[oldestID].persistent
		delete(a.sessions, oldestID)
	}
	persistent := lifetime > adminSessionLifetime && a.storePath != ""
	a.sessions[hash] = adminSession{csrf: rand.Text(), expires: now.Add(lifetime), persistent: persistent}
	if persistent {
		a.trimPersistentLocked()
	}
	if persistent || changed {
		a.persistLocked()
	}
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
		if ok && session.persistent {
			a.persistLocked()
		}
		return [32]byte{}, adminSession{}, false
	}
	return id, session, true
}

// removeAllSessions 使所有设备上的登录失效（包括已持久化的“保持登录”会话）。
func (a *adminAuth) removeAllSessions() {
	a.mu.Lock()
	defer a.mu.Unlock()
	persistent := false
	for id, s := range a.sessions {
		persistent = persistent || s.persistent
		delete(a.sessions, id)
	}
	if persistent {
		a.persistLocked()
	}
}

func (a *adminAuth) removeSession(id [32]byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if session, ok := a.sessions[id]; ok {
		delete(a.sessions, id)
		if session.persistent {
			a.persistLocked()
		}
	}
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
