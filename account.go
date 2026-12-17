package main

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
)

// storedCredentials 是网页“账号设置”保存的管理员凭据，只含加盐的 PBKDF2 哈希，不含明文密码。
// 文件存在时优先于环境变量；删除它并重启即可恢复为环境变量里的初始账号和密码。
type storedCredentials struct {
	Username   string `json:"username"`
	Salt       string `json:"salt"`
	Hash       string `json:"hash"`
	Iterations int    `json:"iterations"`
}

var errWrongPassword = errors.New("当前密码不正确。")

// readStoredCredentials 读取网页保存的凭据；文件不存在时返回 nil, nil。
func readStoredCredentials(path string) (*storedCredentials, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var stored storedCredentials
	if err := json.Unmarshal(data, &stored); err != nil {
		return nil, fmt.Errorf("parse %s: %w (delete it to fall back to the environment credentials)", path, err)
	}
	return &stored, nil
}

// newStoredAdminAuth 用网页保存的凭据创建认证器。
func newStoredAdminAuth(stored *storedCredentials, secureCookie bool) (*adminAuth, error) {
	salt, saltErr := hex.DecodeString(stored.Salt)
	hash, hashErr := hex.DecodeString(stored.Hash)
	if !adminUsernamePattern.MatchString(stored.Username) || saltErr != nil || len(salt) != 16 || hashErr != nil || len(hash) != sha256.Size || stored.Iterations != adminPasswordIterations {
		return nil, errors.New("the saved admin credentials are invalid; delete the file to fall back to the environment credentials")
	}
	auth := newAdminAuthBase(stored.Username, secureCookie)
	auth.stored = true
	auth.salt = [16]byte(salt)
	auth.passwordHash = [32]byte(hash)
	return auth, nil
}

// storedBindingKeyLocked 由保存的密码哈希派生会话文件的绑定密钥：修改凭据时和重启加载时结果一致，
// 所以改完账号密码后，当前浏览器的“保持登录”在重启后仍然有效。调用方须持有 a.mu（或在启动阶段独占）。
func (a *adminAuth) storedBindingKeyLocked() [32]byte {
	h := sha256.New()
	h.Write([]byte("easypanel-session-binding-v2\x00"))
	h.Write(a.usernameHash[:])
	h.Write(a.salt[:])
	h.Write(a.passwordHash[:])
	return [32]byte(h.Sum(nil))
}

func (a *adminAuth) currentUsername() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.username
}

// changeCredentials 校验当前密码后修改账号和（可选的）密码，写入凭据文件并使所有会话失效。
// newPassword 为空表示只改账号。
func (a *adminAuth) changeCredentials(current, newUsername, newPassword string) error {
	if a.credPath == "" {
		return errors.New("当前运行方式不支持在网页修改账号。")
	}
	if len(current) > 1024 {
		return errWrongPassword
	}
	_, wantHash, salt := a.credentials()
	derived, err := pbkdf2.Key(sha256.New, current, salt[:], adminPasswordIterations, sha256.Size)
	if err != nil || subtle.ConstantTimeCompare(derived, wantHash[:]) != 1 {
		return errWrongPassword
	}
	if !adminUsernamePattern.MatchString(newUsername) {
		return errors.New("账号须为 1–64 位字母、数字或 ._@-，并以字母或数字开头。")
	}
	if newPassword != "" && !validAdminPassword(newPassword) {
		return fmt.Errorf("新密码至少 %d 个字符，且不能包含换行。", adminPasswordMinLength)
	}
	if newPassword == "" && newUsername == a.currentUsername() {
		return errors.New("账号和密码都没有变化。")
	}
	newSalt, newHash := salt, wantHash
	if newPassword != "" {
		rand.Read(newSalt[:])
		key, err := pbkdf2.Key(sha256.New, newPassword, newSalt[:], adminPasswordIterations, sha256.Size)
		if err != nil {
			return err
		}
		newHash = [32]byte(key)
	}
	data, err := json.MarshalIndent(storedCredentials{
		Username:   newUsername,
		Salt:       hex.EncodeToString(newSalt[:]),
		Hash:       hex.EncodeToString(newHash[:]),
		Iterations: adminPasswordIterations,
	}, "", "  ")
	if err != nil {
		return err
	}
	// 先落盘再改内存：写入失败时保持原凭据，不会出现“页面说改了、重启后又变回去”。
	if err := os.MkdirAll(filepath.Dir(a.credPath), 0o700); err != nil {
		return fmt.Errorf("保存失败：%v", err)
	}
	if err := writeAtomic(a.credPath, append(data, '\n'), 0o600); err != nil {
		return fmt.Errorf("保存失败：%v", err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.username = newUsername
	a.usernameHash = sha256.Sum256([]byte(newUsername))
	a.salt, a.passwordHash = newSalt, newHash
	a.stored = true
	a.credKey = a.storedBindingKeyLocked()
	for id := range a.sessions {
		delete(a.sessions, id)
	}
	a.persistLocked()
	return nil
}

// accountRequest 是 PUT /api/account 的请求体。NewPassword 为空表示只改账号。
type accountRequest struct {
	Username        string `json:"username"`
	NewPassword     string `json:"new_password"`
	CurrentPassword string `json:"current_password"`
}

// account 处理设置页「账号」标签的 JSON 接口：GET 读取当前账号，PUT 修改账号和密码。
// 写操作校验会话级 CSRF（X-CSRF-Token，取自 /api/session）。
// 当前密码错误返回 400 而不是 401，避免前端误判为登录失效。
func (a *adminAuth) account(w http.ResponseWriter, r *http.Request, session adminSession) {
	w.Header().Set("Cache-Control", "no-store")
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		writeRuleJSON(w, http.StatusOK, map[string]any{"username": a.currentUsername(), "editable": a.credPath != "", "csrf": session.csrf})
	case http.MethodPut:
		if subtle.ConstantTimeCompare([]byte(session.csrf), []byte(r.Header.Get("X-CSRF-Token"))) != 1 {
			writeRuleJSON(w, http.StatusForbidden, map[string]string{"error": "页面已失效，请刷新后重试。"})
			return
		}
		var body accountRequest
		if !decodeWebJSON(w, r, &body) {
			writeRuleJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式不正确。"})
			return
		}
		select {
		case a.workers <- struct{}{}:
			defer func() { <-a.workers }()
		default:
			w.Header().Set("Retry-After", "2")
			writeRuleJSON(w, http.StatusTooManyRequests, map[string]string{"error": "请求过多，请稍后再试。"})
			return
		}
		// 与登录共用频率限制，防止借此接口猜测当前密码。
		if delay := a.limitLogin(r.RemoteAddr); delay > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(delay))
			writeRuleJSON(w, http.StatusTooManyRequests, map[string]string{"error": "尝试次数过多，请稍后再试。"})
			return
		}
		if err := a.changeCredentials(body.CurrentPassword, body.Username, body.NewPassword); err != nil {
			writeRuleJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		// 所有旧会话已失效；给当前浏览器发新会话，沿用原来的“保持登录”选择。
		lifetime := adminSessionLifetime
		if session.persistent || session.expires.Sub(a.now()) > adminSessionLifetime {
			lifetime = adminRememberLifetime
		}
		a.setCookie(w, "session", a.createSession(lifetime), lifetime)
		writeRuleJSON(w, http.StatusOK, map[string]any{"username": a.currentUsername()})
	default:
		w.Header().Set("Allow", "GET, HEAD, PUT")
		writeRuleJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

// loadAdminAuth 按优先级加载管理员凭据：网页保存的凭据文件 > 环境变量。
// 返回的 password 仅在使用环境变量时非空，用于派生会话绑定密钥。
func loadAdminAuth(credPath string, secureCookie bool) (*adminAuth, string, error) {
	stored, err := readStoredCredentials(credPath)
	if err != nil {
		return nil, "", err
	}
	if stored != nil {
		auth, err := newStoredAdminAuth(stored, secureCookie)
		if err != nil {
			return nil, "", fmt.Errorf("%s: %w", credPath, err)
		}
		auth.credPath = credPath
		log.Printf("使用网页“账号设置”保存的管理员账号 %s；忘记密码时删除 %s 并重启，即恢复为环境变量中的初始账号和密码。", stored.Username, credPath)
		return auth, "", nil
	}
	password, err := environmentSecret("EASYPANEL_ADMIN_PASSWORD")
	if err != nil {
		return nil, "", err
	}
	auth, err := newAdminAuth(os.Getenv("EASYPANEL_ADMIN_USER"), password, secureCookie)
	if err != nil {
		return nil, "", err
	}
	auth.credPath = credPath
	return auth, password, nil
}
