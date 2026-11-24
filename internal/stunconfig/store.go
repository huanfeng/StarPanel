package stunconfig

import (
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
	autoFeedServers = 8
	maxConfigBytes  = 512 << 10
)

var ErrProtocol = errors.New("协议必须为 TCP 或 UDP")

type Config struct {
	TCPManual  string    `json:"tcp_manual"`
	UDPManual  string    `json:"udp_manual"`
	TCPActive  *[]string `json:"tcp_active"`
	UDPActive  *[]string `json:"udp_active"`
	TCPServers []string  `json:"tcp_servers,omitempty"`
	UDPServers []string  `json:"udp_servers,omitempty"`
	TCPFeedURL string    `json:"tcp_feed_url"`
	UDPFeedURL string    `json:"udp_feed_url"`
}

type Feed struct {
	URL       string    `json:"url"`
	Servers   []string  `json:"servers"`
	UpdatedAt time.Time `json:"updated_at,omitzero"`
}

type Snapshot struct {
	Config
	TCPDiagnostic       *[]string `json:"tcp_diagnostic"`
	UDPDiagnostic       *[]string `json:"udp_diagnostic"`
	BuiltinTCPServers   []string  `json:"builtin_tcp_servers"`
	BuiltinUDPServers   []string  `json:"builtin_udp_servers"`
	TCPFeed             Feed      `json:"tcp_feed"`
	UDPFeed             Feed      `json:"udp_feed"`
	EffectiveTCPServers []string  `json:"effective_tcp_servers"`
	EffectiveUDPServers []string  `json:"effective_udp_servers"`
}

type settings struct {
	Version int `json:"version"`
	Config
	TCPFeed       Feed      `json:"tcp_feed"`
	UDPFeed       Feed      `json:"udp_feed"`
	TCPDiagnostic *[]string `json:"tcp_diagnostic"`
	UDPDiagnostic *[]string `json:"udp_diagnostic"`
}

type Store struct {
	path        string
	fallbackTCP []string
	fallbackUDP []string
	transport   http.RoundTripper
	mu          sync.RWMutex
	saved       settings
	refreshID   map[string]uint64
}

// Open reads existing settings without making a network request. The fallback
// server lists are used when there is no explicit setting or cached feed.
func Open(path string, fallbackTCP, fallbackUDP []string) (*Store, error) {
	tcp, err := normalizeServers(fallbackTCP, false)
	if err != nil {
		return nil, fmt.Errorf("TCP STUN 默认服务器: %w", err)
	}
	udp, err := normalizeServers(fallbackUDP, false)
	if err != nil {
		return nil, fmt.Errorf("UDP STUN 默认服务器: %w", err)
	}
	saved, err := readSettings(path)
	if err != nil {
		return nil, err
	}
	return &Store{
		path: path, fallbackTCP: tcp, fallbackUDP: udp, saved: saved,
		refreshID: make(map[string]uint64),
	}, nil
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
		return effective(s.saved.TCPActive, s.saved.TCPServers, s.saved.TCPFeed.Servers, s.fallbackTCP)
	case "udp":
		return effective(s.saved.UDPActive, s.saved.UDPServers, s.saved.UDPFeed.Servers, s.fallbackUDP)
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
	for _, protocol := range []string{"tcp", "udp"} {
		if next.source(protocol) != s.saved.source(protocol) {
			s.refreshID[protocol]++
		}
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

// Refresh replaces one cached feed after a successful download and validation.
// A failing refresh leaves both the last successful feed and the manual list in place.
func (s *Store) Refresh(ctx context.Context, protocol string) (Snapshot, error) {
	if protocol != "tcp" && protocol != "udp" {
		return s.Snapshot(), ErrProtocol
	}
	s.mu.Lock()
	source := s.saved.source(protocol)
	s.refreshID[protocol]++
	refreshID := s.refreshID[protocol]
	s.mu.Unlock()
	servers, err := fetchFeed(ctx, s.transport, source)
	if err != nil {
		return s.Snapshot(), err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return s.snapshot(), err
	}
	if refreshID != s.refreshID[protocol] {
		return s.snapshot(), errors.New("STUN 列表更新请求已被更新的设置或请求替代")
	}
	next := s.saved
	list := Feed{URL: source, Servers: servers, UpdatedAt: time.Now().UTC()}
	if protocol == "tcp" {
		next.TCPFeed = list
	} else {
		next.UDPFeed = list
	}
	if err := writeSettings(s.path, next); err != nil {
		return s.snapshot(), err
	}
	s.saved = next
	return s.snapshot(), nil
}

func (s *Store) snapshot() Snapshot {
	config := s.saved.Config
	config.TCPServers = slices.Clone(config.TCPServers)
	config.UDPServers = slices.Clone(config.UDPServers)
	config.TCPActive = cloneSelection(config.TCPActive)
	config.UDPActive = cloneSelection(config.UDPActive)
	return Snapshot{
		Config:            config,
		TCPDiagnostic:     cloneSelection(s.saved.TCPDiagnostic),
		UDPDiagnostic:     cloneSelection(s.saved.UDPDiagnostic),
		BuiltinTCPServers: append([]string{}, s.fallbackTCP...),
		BuiltinUDPServers: append([]string{}, s.fallbackUDP...),
		TCPFeed:           cloneFeed(s.saved.TCPFeed), UDPFeed: cloneFeed(s.saved.UDPFeed),
		EffectiveTCPServers: effective(config.TCPActive, config.TCPServers, s.saved.TCPFeed.Servers, s.fallbackTCP),
		EffectiveUDPServers: effective(config.UDPActive, config.UDPServers, s.saved.UDPFeed.Servers, s.fallbackUDP),
	}
}

func cloneFeed(feed Feed) Feed {
	feed.Servers = append([]string{}, feed.Servers...)
	return feed
}

func cloneSelection(active *[]string) *[]string {
	if active == nil {
		return nil
	}
	cloned := append([]string{}, (*active)...)
	return &cloned
}

func effective(active *[]string, configured, cached, fallback []string) []string {
	if active != nil {
		return append([]string{}, (*active)...)
	}
	if len(configured) > 0 {
		return slices.Clone(configured)
	}
	if len(cached) > 0 {
		return slices.Clone(cached[:min(len(cached), autoFeedServers)])
	}
	return append([]string{}, fallback...)
}

func (c *Config) normalize() error {
	var err error
	if c.TCPManual, c.TCPServers, err = normalizeManual(c.TCPManual, c.TCPServers); err != nil {
		return fmt.Errorf("TCP STUN 服务器: %w", err)
	}
	if c.UDPManual, c.UDPServers, err = normalizeManual(c.UDPManual, c.UDPServers); err != nil {
		return fmt.Errorf("UDP STUN 服务器: %w", err)
	}
	if c.TCPActive, err = normalizeSelection(c.TCPActive); err != nil {
		return fmt.Errorf("TCP STUN 生效列表: %w", err)
	}
	if c.UDPActive, err = normalizeSelection(c.UDPActive); err != nil {
		return fmt.Errorf("UDP STUN 生效列表: %w", err)
	}
	if c.TCPFeedURL, err = normalizeFeedURL(c.TCPFeedURL); err != nil {
		return fmt.Errorf("TCP STUN 列表来源: %w", err)
	}
	if c.UDPFeedURL, err = normalizeFeedURL(c.UDPFeedURL); err != nil {
		return fmt.Errorf("UDP STUN 列表来源: %w", err)
	}
	return nil
}

func normalizeManual(text string, legacy []string) (string, []string, error) {
	if text == "" {
		servers, err := normalizeServers(legacy, false)
		return strings.Join(servers, "\n"), servers, err
	}
	servers, err := normalizeServers(strings.Split(strings.TrimPrefix(text, "\ufeff"), "\n"), true)
	return text, servers, err
}

func normalizeSelection(active *[]string) (*[]string, error) {
	if active == nil {
		return nil, nil
	}
	servers, err := normalizeServers(*active, false)
	return &servers, err
}

func (s settings) source(protocol string) string {
	if protocol == "tcp" {
		if s.TCPFeedURL != "" {
			return s.TCPFeedURL
		}
		return DefaultTCPFeedURL
	}
	if s.UDPFeedURL != "" {
		return s.UDPFeedURL
	}
	return DefaultUDPFeedURL
}

func readSettings(path string) (settings, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return settings{Version: 1}, nil
	}
	if err != nil {
		return settings{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return settings{}, err
	}
	if info.Size() > maxConfigBytes {
		return settings{}, errors.New("STUN 配置文件过大")
	}
	var saved settings
	decoder := json.NewDecoder(io.LimitReader(f, maxConfigBytes))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&saved); err != nil {
		return settings{}, err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) || saved.Version != 1 {
		return settings{}, errors.New("STUN 配置文件格式或版本无效")
	}
	if err := saved.Config.normalize(); err != nil {
		return settings{}, err
	}
	if saved.TCPDiagnostic, err = normalizeSelection(saved.TCPDiagnostic); err != nil {
		return settings{}, err
	}
	if saved.UDPDiagnostic, err = normalizeSelection(saved.UDPDiagnostic); err != nil {
		return settings{}, err
	}
	for _, feed := range []*Feed{&saved.TCPFeed, &saved.UDPFeed} {
		if feed.URL, err = normalizeFeedURL(feed.URL); err != nil {
			return settings{}, err
		}
		if len(feed.Servers) > maxFeedServers {
			return settings{}, errors.New("已缓存的 STUN 列表过长")
		}
		if feed.Servers, err = normalizeServers(feed.Servers, false); err != nil {
			return settings{}, err
		}
	}
	return saved, nil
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
	// Only the manual text is persisted. The in-memory arrays also support
	// effective selection and legacy API clients.
	saved.TCPServers, saved.UDPServers = nil, nil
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
