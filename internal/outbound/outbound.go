// Package outbound 管理下载时可选用的代理。各功能只保存代理的 ID，发起请求时再取用对应的 Transport。
package outbound

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	maxProxies  = 20
	testTimeout = 10 * time.Second
	// TestURL 是连通测试的目标：需要代理的下载目前都来自 GitHub。
	TestURL = "https://github.com/robots.txt"
)

var (
	ErrNotFound = errors.New("所选代理不存在，可能已被删除，请重新选择")
	schemes     = []string{"http", "https", "socks5", "socks5h"}
)

// Proxy 是一个代理。Password 只在写入时使用：nil 表示保留原密码。
type Proxy struct {
	ID       string  `json:"id"`
	Name     string  `json:"name"`
	Scheme   string  `json:"scheme"`
	Address  string  `json:"address"` // 主机:端口
	Username string  `json:"username"`
	Password *string `json:"password,omitempty"`
}

// View 是对外展示的代理，不含密码。
type View struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Scheme      string `json:"scheme"`
	Address     string `json:"address"`
	Username    string `json:"username"`
	PasswordSet bool   `json:"password_set"`
}

type Store struct {
	path    string
	testURL string
	mu      sync.Mutex
	proxies []Proxy
}

func Open(path string) (*Store, error) {
	s := &Store{path: path, testURL: TestURL}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &s.proxies); err != nil {
		return nil, fmt.Errorf("解析代理设置: %w", err)
	}
	return s, nil
}

func (p Proxy) view() View {
	return View{ID: p.ID, Name: p.Name, Scheme: p.Scheme, Address: p.Address, Username: p.Username, PasswordSet: p.Password != nil && *p.Password != ""}
}

func (s *Store) List() []View {
	s.mu.Lock()
	defer s.mu.Unlock()
	views := make([]View, len(s.proxies))
	for i, p := range s.proxies {
		views[i] = p.view()
	}
	return views
}

func (p *Proxy) normalize() error {
	p.Name, p.Scheme, p.Address = strings.TrimSpace(p.Name), strings.ToLower(strings.TrimSpace(p.Scheme)), strings.TrimSpace(p.Address)
	if p.Name == "" || utf8.RuneCountInString(p.Name) > 40 || strings.ContainsAny(p.Name, "\r\n\x00") {
		return errors.New("名称须为 1–40 个字符")
	}
	if !slices.Contains(schemes, p.Scheme) {
		return errors.New("代理类型须为 HTTP、HTTPS 或 SOCKS5")
	}
	host, port, err := net.SplitHostPort(p.Address)
	number, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || portErr != nil || number == 0 || host == "" || strings.ContainsAny(host, "/@?# \t\r\n") {
		return errors.New("代理地址须为「主机:端口」，例如 192.168.1.2:7890")
	}
	if p.Username == "" {
		p.Password = nil
	}
	if len(p.Username) > 255 || (p.Password != nil && len(*p.Password) > 255) {
		return errors.New("代理账号或密码过长")
	}
	return nil
}

// Save 新建（ID 为空）或修改代理。
func (s *Store) Save(p Proxy) (View, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := slices.Clone(s.proxies)
	if p.ID == "" {
		if err := p.normalize(); err != nil {
			return View{}, err
		}
		if len(next) >= maxProxies {
			return View{}, fmt.Errorf("最多保存 %d 个代理", maxProxies)
		}
		var raw [8]byte
		_, _ = rand.Read(raw[:])
		p.ID = hex.EncodeToString(raw[:])
		next = append(next, p)
	} else {
		i := s.indexLocked(p.ID)
		if i < 0 {
			return View{}, ErrNotFound
		}
		if err := p.keepPassword(next[i]); err != nil {
			return View{}, err
		}
		next[i] = p
	}
	if err := s.write(next); err != nil {
		return View{}, err
	}
	s.proxies = next
	return p.view(), nil
}

// keepPassword 在未填写新密码时沿用旧密码。地址变化时必须重新填写，避免把已保存的密码发给另一台服务器。
func (p *Proxy) keepPassword(old Proxy) error {
	keep := p.Password == nil
	if keep {
		p.Password = old.Password
	}
	if err := p.normalize(); err != nil {
		return err
	}
	if keep && p.Password != nil && *p.Password != "" && (p.Address != old.Address || p.Scheme != old.Scheme) {
		return errors.New("修改代理类型或地址时，请重新填写密码")
	}
	return nil
}

func (s *Store) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.indexLocked(id)
	if i < 0 {
		return ErrNotFound
	}
	next := slices.Delete(slices.Clone(s.proxies), i, i+1)
	if err := s.write(next); err != nil {
		return err
	}
	s.proxies = next
	return nil
}

func (s *Store) indexLocked(id string) int {
	return slices.IndexFunc(s.proxies, func(p Proxy) bool { return p.ID == id })
}

// Check 确认 ID 可用；空 ID 表示不使用代理。
func (s *Store) Check(id string) error {
	_, err := s.Transport(id)
	return err
}

// Transport 返回经指定代理发送请求的 Transport。空 ID 使用默认网络：直连，
// 或遵循 HTTPS_PROXY 等环境变量。代理不存在时报错，不会悄悄改为直连。
func (s *Store) Transport(id string) (http.RoundTripper, error) {
	if id == "" {
		return http.DefaultTransport, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.indexLocked(id)
	if i < 0 {
		return nil, ErrNotFound
	}
	return s.proxies[i].transport(), nil
}

func (p Proxy) transport() *http.Transport {
	u := &url.URL{Scheme: p.Scheme, Host: p.Address}
	if p.Username != "" {
		password := ""
		if p.Password != nil {
			password = *p.Password
		}
		u.User = url.UserPassword(p.Username, password)
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = http.ProxyURL(u)
	t.DisableKeepAlives = true // 每次下载单独建立连接，不留空闲连接
	return t
}

// Test 用草稿访问 GitHub 并返回耗时。草稿带 ID 且未填密码时使用已保存的密码。
func (s *Store) Test(ctx context.Context, p Proxy) (time.Duration, error) {
	if p.ID == "" {
		if err := p.normalize(); err != nil {
			return 0, err
		}
	} else {
		s.mu.Lock()
		i := s.indexLocked(p.ID)
		if i < 0 {
			s.mu.Unlock()
			return 0, ErrNotFound
		}
		old := s.proxies[i]
		s.mu.Unlock()
		if err := p.keepPassword(old); err != nil {
			return 0, err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, testTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.testURL, nil)
	if err != nil {
		return 0, err
	}
	started := time.Now()
	client := &http.Client{Transport: p.transport(), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return 0, errors.New("连接超时，请检查代理地址是否正确、代理能否访问 GitHub")
		}
		var requestError *url.Error
		if errors.As(err, &requestError) {
			err = requestError.Err
		}
		return 0, fmt.Errorf("无法通过代理访问 GitHub: %w", err)
	}
	res.Body.Close()
	if res.StatusCode >= 400 {
		return 0, fmt.Errorf("通过代理访问 GitHub 返回 HTTP %d", res.StatusCode)
	}
	return time.Since(started), nil
}

func (s *Store) write(proxies []Proxy) error {
	data, err := json.MarshalIndent(proxies, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".outbound-*") // 权限 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if err = errors.Join(err, tmp.Sync(), tmp.Close()); err != nil {
		return fmt.Errorf("保存代理设置失败: %w", err)
	}
	return os.Rename(tmp.Name(), s.path)
}
