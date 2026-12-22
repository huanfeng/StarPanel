package stunconfig

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// importServers 是「从在线列表导入」最多填入的条目数：列表按顺序逐个尝试，太长没有意义。
	importServers   = 16
	maxConfigBytes  = 512 << 10
	settingsVersion = 2
)

var ErrProtocol = errors.New("协议必须为 TCP 或 UDP")

// Config 是每个协议的一份全局服务器列表，按顺序优先；空列表表示使用内置默认列表。
// FeedURL 是「从在线列表导入」的下载地址，空串表示内置默认地址。
type Config struct {
	TCPServers []string `json:"tcp_servers"`
	UDPServers []string `json:"udp_servers"`
	TCPFeedURL string   `json:"tcp_feed_url,omitempty"`
	UDPFeedURL string   `json:"udp_feed_url,omitempty"`
	// FeedProxy 是下载在线列表所用代理的 ID，空串表示不使用代理。
	FeedProxy string `json:"feed_proxy,omitempty"`
}

type Snapshot struct {
	Config
	TCPDiagnostic       *[]string `json:"tcp_diagnostic"`
	UDPDiagnostic       *[]string `json:"udp_diagnostic"`
	BuiltinTCPServers   []string  `json:"builtin_tcp_servers"`
	BuiltinUDPServers   []string  `json:"builtin_udp_servers"`
	EffectiveTCPServers []string  `json:"effective_tcp_servers"`
	EffectiveUDPServers []string  `json:"effective_udp_servers"`
	DefaultTCPFeedURL   string    `json:"default_tcp_feed_url"`
	DefaultUDPFeedURL   string    `json:"default_udp_feed_url"`
}

type settings struct {
	Version int `json:"version"`
	Config
	TCPDiagnostic *[]string `json:"tcp_diagnostic"`
	UDPDiagnostic *[]string `json:"udp_diagnostic"`
}

type Store struct {
	path        string
	fallbackTCP []string
	fallbackUDP []string
	transport   http.RoundTripper
	// Transport 按代理 ID 返回下载在线列表所用的 Transport；在开始服务前设置。
	Transport func(proxy string) (http.RoundTripper, error)
	mu        sync.RWMutex
	saved     settings
}

// Open reads existing settings without making a network request. The fallback
// server lists are used when a protocol has no configured servers.
func Open(path string, fallbackTCP, fallbackUDP []string) (*Store, error) {
	tcp, err := normalizeServers(fallbackTCP, false)
	if err != nil {
		return nil, fmt.Errorf("TCP STUN 默认服务器: %w", err)
	}
	udp, err := normalizeServers(fallbackUDP, false)
	if err != nil {
		return nil, fmt.Errorf("UDP STUN 默认服务器: %w", err)
	}
	saved, migrated, err := readSettings(path, tcp, udp)
	if err != nil {
		return nil, err
	}
	if migrated {
		// 旧格式只在内存中迁移也能用，写回失败不影响启动，下次保存时会再写。
		_ = writeSettings(path, saved)
	}
	return &Store{path: path, fallbackTCP: tcp, fallbackUDP: udp, saved: saved}, nil
}

func (s *Store) Snapshot() Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.snapshot()
}

func (s *Store) Servers(protocol string) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	switch protocol {
	case "tcp":
		return effective(s.saved.TCPServers, s.fallbackTCP)
	case "udp":
		return effective(s.saved.UDPServers, s.fallbackUDP)
	default:
		return nil
	}
}

func (s *Store) Set(config Config) (Snapshot, error) {
	if err := config.normalize(); err != nil {
		return s.Snapshot(), err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.saved
	next.Config = config
	if err := writeSettings(s.path, next); err != nil {
		return s.snapshot(), err
	}
	s.saved = next
	return s.snapshot(), nil
}

// SetDiagnostic saves the selection for one diagnostic protocol. A nil
// selection follows the current effective STUN servers.
func (s *Store) SetDiagnostic(protocol string, servers *[]string) error {
	if protocol != "tcp" && protocol != "udp" {
		return ErrProtocol
	}
	active, err := normalizeSelection(servers)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.saved
	if protocol == "tcp" {
		next.TCPDiagnostic = active
	} else {
		next.UDPDiagnostic = active
	}
	if err := writeSettings(s.path, next); err != nil {
		return err
	}
	s.saved = next
	return nil
}

// Fetch downloads the online list for one protocol and returns its first entries.
// source overrides the saved address (the page may try one before saving); empty
// uses the saved address, or the built-in one. Nothing is saved: the page puts
// the entries into the list for review. A nil proxy uses the saved selection.
func (s *Store) Fetch(ctx context.Context, protocol, source string, proxy *string) ([]string, error) {
	if protocol != "tcp" && protocol != "udp" {
		return nil, ErrProtocol
	}
	source, err := normalizeFeedURL(source, "")
	if err != nil {
		return nil, err
	}
	s.mu.RLock()
	saved := s.saved.Config
	s.mu.RUnlock()
	if source == "" {
		source = feedURL(protocol, saved)
	}
	if proxy == nil {
		proxy = &saved.FeedProxy
	}
	transport := s.transport
	if s.Transport != nil {
		if transport, err = s.Transport(*proxy); err != nil {
			return nil, err
		}
	}
	servers, err := fetchFeed(ctx, transport, source)
	if err != nil {
		return nil, err
	}
	return servers[:min(len(servers), importServers)], nil
}

func (s *Store) snapshot() Snapshot {
	return Snapshot{
		Config: Config{
			TCPServers: slices.Clone(s.saved.TCPServers),
			UDPServers: slices.Clone(s.saved.UDPServers),
			TCPFeedURL: s.saved.TCPFeedURL,
			UDPFeedURL: s.saved.UDPFeedURL,
			FeedProxy:  s.saved.FeedProxy,
		},
		TCPDiagnostic:       cloneSelection(s.saved.TCPDiagnostic),
		UDPDiagnostic:       cloneSelection(s.saved.UDPDiagnostic),
		BuiltinTCPServers:   slices.Clone(s.fallbackTCP),
		BuiltinUDPServers:   slices.Clone(s.fallbackUDP),
		EffectiveTCPServers: effective(s.saved.TCPServers, s.fallbackTCP),
		EffectiveUDPServers: effective(s.saved.UDPServers, s.fallbackUDP),
		DefaultTCPFeedURL:   DefaultTCPFeedURL,
		DefaultUDPFeedURL:   DefaultUDPFeedURL,
	}
}

// feedURL 返回某协议实际使用的在线列表地址。
func feedURL(protocol string, c Config) string {
	if protocol == "tcp" {
		return cmp.Or(c.TCPFeedURL, DefaultTCPFeedURL)
	}
	return cmp.Or(c.UDPFeedURL, DefaultUDPFeedURL)
}

func cloneSelection(active *[]string) *[]string {
	if active == nil {
		return nil
	}
	cloned := append([]string{}, (*active)...)
	return &cloned
}

func effective(configured, fallback []string) []string {
	if len(configured) > 0 {
		return slices.Clone(configured)
	}
	return slices.Clone(fallback)
}

func (c *Config) normalize() error {
	var err error
	if c.TCPServers, err = normalizeList(c.TCPServers); err != nil {
		return fmt.Errorf("TCP STUN 服务器: %w", err)
	}
	if c.UDPServers, err = normalizeList(c.UDPServers); err != nil {
		return fmt.Errorf("UDP STUN 服务器: %w", err)
	}
	if c.TCPFeedURL, err = normalizeFeedURL(c.TCPFeedURL, DefaultTCPFeedURL); err != nil {
		return fmt.Errorf("TCP 在线列表: %w", err)
	}
	if c.UDPFeedURL, err = normalizeFeedURL(c.UDPFeedURL, DefaultUDPFeedURL); err != nil {
		return fmt.Errorf("UDP 在线列表: %w", err)
	}
	return nil
}

func normalizeList(entries []string) ([]string, error) {
	servers, err := normalizeServers(entries, true)
	if len(servers) == 0 {
		servers = nil
	}
	return servers, err
}

func normalizeSelection(active *[]string) (*[]string, error) {
	if active == nil {
		return nil, nil
	}
	servers, err := normalizeServers(*active, false)
	return &servers, err
}

// legacySettings 是版本 1 的格式：手动、远程、内置三个来源加自选优先级。
type legacySettings struct {
	Version       int        `json:"version"`
	TCPManual     string     `json:"tcp_manual"`
	UDPManual     string     `json:"udp_manual"`
	TCPActive     *[]string  `json:"tcp_active"`
	UDPActive     *[]string  `json:"udp_active"`
	TCPServers    []string   `json:"tcp_servers,omitempty"`
	UDPServers    []string   `json:"udp_servers,omitempty"`
	TCPFeedURL    string     `json:"tcp_feed_url"`
	UDPFeedURL    string     `json:"udp_feed_url"`
	TCPFeed       legacyFeed `json:"tcp_feed"`
	UDPFeed       legacyFeed `json:"udp_feed"`
	TCPDiagnostic *[]string  `json:"tcp_diagnostic"`
	UDPDiagnostic *[]string  `json:"udp_diagnostic"`
}

type legacyFeed struct {
	URL       string    `json:"url"`
	Servers   []string  `json:"servers"`
	UpdatedAt time.Time `json:"updated_at,omitzero"`
}

// migrate 把旧格式当时实际生效的列表保存为新列表；与内置列表相同则留空，继续跟随内置默认值。
func (l legacySettings) migrate(fallbackTCP, fallbackUDP []string) (settings, error) {
	pick := func(manual string, legacy []string, active *[]string, feed []string, fallback []string) ([]string, error) {
		var configured []string
		var err error
		if manual != "" {
			configured, err = normalizeServers(strings.Split(strings.TrimPrefix(manual, "\ufeff"), "\n"), true)
		} else {
			configured, err = normalizeServers(legacy, false)
		}
		if err != nil {
			return nil, err
		}
		var list []string
		switch {
		case active != nil:
			if list, err = normalizeServers(*active, false); err != nil {
				return nil, err
			}
		case len(configured) > 0:
			list = configured
		case len(feed) > 0:
			if list, err = normalizeServers(feed[:min(len(feed), 8)], false); err != nil {
				return nil, err
			}
		}
		if len(list) == 0 || slices.Equal(list, fallback) {
			return nil, nil
		}
		return list, nil
	}
	var next settings
	var err error
	next.Version = settingsVersion
	if next.TCPServers, err = pick(l.TCPManual, l.TCPServers, l.TCPActive, l.TCPFeed.Servers, fallbackTCP); err != nil {
		return settings{}, fmt.Errorf("TCP STUN 服务器: %w", err)
	}
	if next.UDPServers, err = pick(l.UDPManual, l.UDPServers, l.UDPActive, l.UDPFeed.Servers, fallbackUDP); err != nil {
		return settings{}, fmt.Errorf("UDP STUN 服务器: %w", err)
	}
	next.TCPDiagnostic, next.UDPDiagnostic = l.TCPDiagnostic, l.UDPDiagnostic
	// 旧格式自定义过的在线列表地址一并保留；无效的地址丢弃，回到内置默认地址。
	next.TCPFeedURL, _ = normalizeFeedURL(cmp.Or(l.TCPFeedURL, l.TCPFeed.URL), DefaultTCPFeedURL)
	next.UDPFeedURL, _ = normalizeFeedURL(cmp.Or(l.UDPFeedURL, l.UDPFeed.URL), DefaultUDPFeedURL)
	return next, nil
}

func decodeStrict(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("STUN 配置文件格式无效")
	}
	return nil
}

func readSettings(path string, fallbackTCP, fallbackUDP []string) (settings, bool, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return settings{Version: settingsVersion}, false, nil
	}
	if err != nil {
		return settings{}, false, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return settings{}, false, err
	}
	if len(data) > maxConfigBytes {
		return settings{}, false, errors.New("STUN 配置文件过大")
	}
	var head struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(data, &head); err != nil {
		return settings{}, false, err
	}
	var saved settings
	migrated := false
	switch head.Version {
	case 1:
		var legacy legacySettings
		if err := decodeStrict(data, &legacy); err != nil {
			return settings{}, false, err
		}
		if saved, err = legacy.migrate(fallbackTCP, fallbackUDP); err != nil {
			return settings{}, false, err
		}
		migrated = true
	case settingsVersion:
		if err := decodeStrict(data, &saved); err != nil {
			return settings{}, false, err
		}
		if err := saved.Config.normalize(); err != nil {
			return settings{}, false, err
		}
	default:
		return settings{}, false, errors.New("STUN 配置文件版本无效")
	}
	if saved.TCPDiagnostic, err = normalizeSelection(saved.TCPDiagnostic); err != nil {
		return settings{}, false, err
	}
	if saved.UDPDiagnostic, err = normalizeSelection(saved.UDPDiagnostic); err != nil {
		return settings{}, false, err
	}
	return saved, migrated, nil
}

func writeSettings(path string, saved settings) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".stun-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	encoder := json.NewEncoder(f)
	encoder.SetIndent("", "  ")
	saved.Version = settingsVersion
	if err := encoder.Encode(saved); err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if info.Size() > maxConfigBytes {
		return errors.New("STUN 配置文件过大")
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
