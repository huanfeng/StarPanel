package proxy

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

const (
	maxSites       = 64
	maxHosts       = 16
	maxCIDRs       = 64
	maxHeaders     = 32
	maxConfigBytes = 4 << 20
)

// Settings 是全局反向代理设置（单例）。
type Settings struct {
	// HTTPListen / HTTPSListen 形如 ":80"、"127.0.0.1:8080"、"[::1]:443"；空表示不监听。
	HTTPListen  string `json:"http_listen"`
	HTTPSListen string `json:"https_listen"`
	// ListenIPv6 开启时，在 IPv4 监听之外再监听 [::] 同端口（仅 IPv6）。
	ListenIPv6          bool   `json:"listen_ipv6"`
	RedirectHTTPToHTTPS bool   `json:"redirect_http_to_https"`
	DefaultCertFile     string `json:"default_cert_file"`
	DefaultKeyFile      string `json:"default_key_file"`
}

// Site 是持久化的反代站点。
type Site struct {
	ID                      string            `json:"id"`
	Name                    string            `json:"name"`
	Enabled                 bool              `json:"enabled"`
	Hosts                   []string          `json:"hosts"`
	PathPrefix              string            `json:"path_prefix"`
	Upstream                string            `json:"upstream"`
	UpstreamInsecureSkipTLS bool              `json:"upstream_insecure_skip_verify"`
	StripPrefix             bool              `json:"strip_prefix"`
	PreserveHost            bool              `json:"preserve_host"`
	RequestHeaders          map[string]string `json:"request_headers"`
	ResponseHeaders         map[string]string `json:"response_headers"`
	TLS                     SiteTLS           `json:"tls"`
	Access                  Access            `json:"access"`
}

type SiteTLS struct {
	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
}

type Access struct {
	AllowCIDRs []string   `json:"allow_cidrs"`
	DenyCIDRs  []string   `json:"deny_cidrs"`
	BasicAuth  *BasicAuth `json:"basic_auth"`
}

// BasicAuth 的 Password 为保密指针：nil 表示保留旧密码；非 nil 表示设置新密码。
// 存盘时 Password 恒为 nil，只保存 PasswordHash（PBKDF2-HMAC-SHA256）。
type BasicAuth struct {
	Username     string  `json:"username"`
	Password     *string `json:"password,omitempty"`
	PasswordHash string  `json:"password_hash,omitempty"`
}

// PublicSite 是对外展示的站点，不含密码或哈希。
type PublicSite struct {
	ID                      string            `json:"id"`
	Name                    string            `json:"name"`
	Enabled                 bool              `json:"enabled"`
	Hosts                   []string          `json:"hosts"`
	PathPrefix              string            `json:"path_prefix"`
	Upstream                string            `json:"upstream"`
	UpstreamInsecureSkipTLS bool              `json:"upstream_insecure_skip_verify"`
	StripPrefix             bool              `json:"strip_prefix"`
	PreserveHost            bool              `json:"preserve_host"`
	RequestHeaders          map[string]string `json:"request_headers"`
	ResponseHeaders         map[string]string `json:"response_headers"`
	TLS                     SiteTLS           `json:"tls"`
	Access                  PublicAccess      `json:"access"`
}

type PublicAccess struct {
	AllowCIDRs []string         `json:"allow_cidrs"`
	DenyCIDRs  []string         `json:"deny_cidrs"`
	BasicAuth  *PublicBasicAuth `json:"basic_auth"`
}

type PublicBasicAuth struct {
	Username    string `json:"username"`
	PasswordSet bool   `json:"password_set"`
}

func (s Site) public() PublicSite {
	p := PublicSite{
		ID: s.ID, Name: s.Name, Enabled: s.Enabled, Hosts: slices.Clone(s.Hosts),
		PathPrefix: s.PathPrefix, Upstream: s.Upstream,
		UpstreamInsecureSkipTLS: s.UpstreamInsecureSkipTLS,
		StripPrefix:             s.StripPrefix, PreserveHost: s.PreserveHost,
		RequestHeaders:  cloneMap(s.RequestHeaders),
		ResponseHeaders: cloneMap(s.ResponseHeaders),
		TLS:             s.TLS,
		Access: PublicAccess{
			AllowCIDRs: nonNil(s.Access.AllowCIDRs),
			DenyCIDRs:  nonNil(s.Access.DenyCIDRs),
		},
	}
	if b := s.Access.BasicAuth; b != nil {
		p.Access.BasicAuth = &PublicBasicAuth{Username: b.Username, PasswordSet: b.PasswordHash != "" || b.Password != nil}
	}
	return p
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return slices.Clone(s)
}

func cloneMap(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return maps.Clone(m)
}

func (s Site) clone() Site {
	s.Hosts = slices.Clone(s.Hosts)
	s.RequestHeaders = maps.Clone(s.RequestHeaders)
	s.ResponseHeaders = maps.Clone(s.ResponseHeaders)
	s.Access.AllowCIDRs = slices.Clone(s.Access.AllowCIDRs)
	s.Access.DenyCIDRs = slices.Clone(s.Access.DenyCIDRs)
	if s.Access.BasicAuth != nil {
		b := *s.Access.BasicAuth
		if b.Password != nil {
			v := *b.Password
			b.Password = &v
		}
		s.Access.BasicAuth = &b
	}
	return s
}

// preserveSecrets 在更新未提交密码时保留旧哈希；同时丢弃客户端自带的哈希，避免绕过哈希流程。
func (s *Site) preserveSecrets(old Site) {
	b := s.Access.BasicAuth
	if b == nil {
		return
	}
	b.PasswordHash = ""
	if b.Password == nil && old.Access.BasicAuth != nil {
		b.PasswordHash = old.Access.BasicAuth.PasswordHash
	}
}

// normalize 校验并规范化站点。checkFiles 为 true 时实际加载证书文件（仅保存时检查，
// 读取已保存配置时不检查，避免证书文件暂时缺失导致整个面板无法启动）。
func (s *Site) normalize(checkFiles bool) error {
	s.Name = strings.TrimSpace(s.Name)
	hosts, err := normalizeHosts(s.Hosts)
	if err != nil {
		return err
	}
	s.Hosts = hosts
	if s.Name == "" {
		s.Name = s.Hosts[0]
	}
	if len([]rune(s.Name)) > 64 {
		return errors.New("名称最长 64 个字符")
	}
	if s.PathPrefix, err = normalizePrefix(s.PathPrefix); err != nil {
		return err
	}
	u, err := parseUpstream(s.Upstream)
	if err != nil {
		return err
	}
	s.Upstream = u.String()
	if s.RequestHeaders, err = normalizeHeaders(s.RequestHeaders, "请求头"); err != nil {
		return err
	}
	if s.ResponseHeaders, err = normalizeHeaders(s.ResponseHeaders, "响应头"); err != nil {
		return err
	}
	s.TLS.CertFile, s.TLS.KeyFile = strings.TrimSpace(s.TLS.CertFile), strings.TrimSpace(s.TLS.KeyFile)
	if err := checkPair(s.TLS.CertFile, s.TLS.KeyFile, checkFiles); err != nil {
		return fmt.Errorf("站点证书: %w", err)
	}
	if s.Access.AllowCIDRs, err = normalizeCIDRs(s.Access.AllowCIDRs); err != nil {
		return fmt.Errorf("允许列表: %w", err)
	}
	if s.Access.DenyCIDRs, err = normalizeCIDRs(s.Access.DenyCIDRs); err != nil {
		return fmt.Errorf("拒绝列表: %w", err)
	}
	if b := s.Access.BasicAuth; b != nil {
		b.Username = strings.TrimSpace(b.Username)
		if b.Username == "" || len(b.Username) > 64 || strings.ContainsAny(b.Username, ":\r\n") {
			return errors.New("Basic 认证用户名无效（非空、不超过 64 字节、不含冒号）")
		}
		if b.Password != nil {
			if *b.Password == "" || len(*b.Password) > 128 {
				return errors.New("Basic 认证密码无效（非空且不超过 128 字节）")
			}
			if b.PasswordHash, err = hashPassword(*b.Password); err != nil {
				return err
			}
			b.Password = nil
		}
		if b.PasswordHash == "" {
			return errors.New("启用 Basic 认证需要设置密码")
		}
		if _, err := parseHash(b.PasswordHash); err != nil {
			return errors.New("Basic 认证密码哈希无效")
		}
	}
	return nil
}

func (s *Settings) normalize(checkFiles bool) error {
	var err error
	if s.HTTPListen, _, err = normalizeListen(s.HTTPListen); err != nil {
		return fmt.Errorf("HTTP 监听地址: %w", err)
	}
	if s.HTTPSListen, _, err = normalizeListen(s.HTTPSListen); err != nil {
		return fmt.Errorf("HTTPS 监听地址: %w", err)
	}
	if s.HTTPListen != "" && s.HTTPListen == s.HTTPSListen && !strings.HasSuffix(s.HTTPListen, ":0") {
		return errors.New("HTTP 与 HTTPS 不能监听相同地址")
	}
	s.DefaultCertFile, s.DefaultKeyFile = strings.TrimSpace(s.DefaultCertFile), strings.TrimSpace(s.DefaultKeyFile)
	if err := checkPair(s.DefaultCertFile, s.DefaultKeyFile, checkFiles); err != nil {
		return fmt.Errorf("默认证书: %w", err)
	}
	return nil
}

func checkPair(cert, key string, load bool) error {
	if (cert == "") != (key == "") {
		return errors.New("证书与私钥必须同时设置")
	}
	if cert == "" || !load {
		return nil
	}
	if _, err := tls.LoadX509KeyPair(cert, key); err != nil {
		return fmt.Errorf("无法加载: %w", err)
	}
	return nil
}

// normalizeListen 校验监听地址，空串合法（表示不监听）。端口 0 仅用于测试（系统分配）。
func normalizeListen(raw string) (string, netip.AddrPort, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", netip.AddrPort{}, nil
	}
	host, portText, err := net.SplitHostPort(raw)
	if err != nil {
		return "", netip.AddrPort{}, errors.New("格式应为 host:port，例如 :443")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 0 || port > 65535 {
		return "", netip.AddrPort{}, errors.New("端口无效")
	}
	var addr netip.Addr
	if host != "" {
		if addr, err = netip.ParseAddr(host); err != nil || addr.Zone() != "" {
			return "", netip.AddrPort{}, errors.New("主机必须是 IP 地址或留空")
		}
		addr = addr.Unmap()
	}
	return net.JoinHostPort(host, portText), netip.AddrPortFrom(addr, uint16(port)), nil
}

func normalizeHosts(list []string) ([]string, error) {
	result := make([]string, 0, len(list))
	for _, raw := range list {
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if host == "" {
			continue
		}
		if !validHost(host) {
			return nil, fmt.Errorf("无效的域名 %q", raw)
		}
		if slices.Contains(result, host) {
			return nil, fmt.Errorf("域名 %q 重复", host)
		}
		result = append(result, host)
	}
	if len(result) == 0 {
		return nil, errors.New("至少需要一个域名")
	}
	if len(result) > maxHosts {
		return nil, fmt.Errorf("最多配置 %d 个域名", maxHosts)
	}
	return result, nil
}

// validHost 接受精确域名与 "*.example.com" 通配（单层）。允许内网单标签主机名。
func validHost(host string) bool {
	name := host
	wild := strings.HasPrefix(host, "*.")
	if wild {
		name = host[2:]
	}
	if len(host) > 253 || name == "" || (wild && !strings.Contains(name, ".")) {
		return false
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return false
	}
	labels := strings.Split(name, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return false
			}
		}
	}
	return strings.Trim(labels[len(labels)-1], "0123456789") != ""
}

func normalizePrefix(p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/", nil
	}
	if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "?#\\") || len(p) > 256 {
		return "", errors.New("路径前缀必须以 / 开头且不含 ? # \\")
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f || r == ' ' {
			return "", errors.New("路径前缀包含非法字符")
		}
	}
	for seg := range strings.SplitSeq(p, "/") {
		if seg == "." || seg == ".." {
			return "", errors.New("路径前缀不能包含 . 或 ..")
		}
	}
	p = strings.TrimRight(p, "/")
	if p == "" {
		return "/", nil
	}
	if strings.Contains(p, "//") {
		return "", errors.New("路径前缀不能包含连续的 /")
	}
	return p, nil
}

// parseUpstream 校验上游地址并返回规范化后的 URL（显式端口，无多余内容）。
func parseUpstream(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("上游必须是 http:// 或 https:// 地址")
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || strings.Contains(raw, "#") {
		return nil, errors.New("上游地址不能包含账号、查询串或片段")
	}
	host, port := strings.ToLower(u.Hostname()), u.Port()
	if host == "" {
		return nil, errors.New("上游缺少主机")
	}
	if _, err := netip.ParseAddr(host); err != nil {
		for _, c := range host {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '.' && c != '_' {
				return nil, errors.New("上游主机名无效")
			}
		}
	}
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return nil, errors.New("上游端口无效")
	}
	u.Host = net.JoinHostPort(host, port)
	if u.Path == "/" {
		u.Path, u.RawPath = "", ""
	}
	return u, nil
}

var forbiddenHeaders = map[string]bool{
	"Host": true, "Content-Length": true, "Transfer-Encoding": true, "Connection": true,
	"Upgrade": true, "Te": true, "Trailer": true, "Keep-Alive": true, "Proxy-Authorization": true,
	"Proxy-Connection": true,
}

func normalizeHeaders(in map[string]string, what string) (map[string]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	if len(in) > maxHeaders {
		return nil, fmt.Errorf("%s最多 %d 个", what, maxHeaders)
	}
	out := make(map[string]string, len(in))
	for name, value := range in {
		name = strings.TrimSpace(name)
		if name == "" || len(name) > 128 {
			return nil, fmt.Errorf("%s名称无效", what)
		}
		for _, c := range name {
			if !(c == '-' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
				return nil, fmt.Errorf("%s名称 %q 无效", what, name)
			}
		}
		name = http.CanonicalHeaderKey(name)
		if forbiddenHeaders[name] {
			return nil, fmt.Errorf("不允许设置%s %s", what, name)
		}
		if len(value) > 1024 {
			return nil, fmt.Errorf("%s %s 的值过长", what, name)
		}
		for _, c := range value {
			if c < 0x20 && c != '\t' || c == 0x7f {
				return nil, fmt.Errorf("%s %s 的值含控制字符", what, name)
			}
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("%s %s 重复", what, name)
		}
		out[name] = value
	}
	return out, nil
}

func normalizeCIDRs(list []string) ([]string, error) {
	if len(list) == 0 {
		return nil, nil
	}
	if len(list) > maxCIDRs {
		return nil, fmt.Errorf("最多 %d 条", maxCIDRs)
	}
	out := make([]string, 0, len(list))
	for _, raw := range list {
		p, err := parseCIDR(raw)
		if err != nil {
			return nil, fmt.Errorf("无效的地址段 %q", raw)
		}
		if s := p.String(); !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out, nil
}

// parseCIDR 同时接受 CIDR 与单个 IP（视为 /32 或 /128）。
func parseCIDR(raw string) (netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if strings.Contains(raw, "/") {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return netip.Prefix{}, err
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// fileSettings 在读取时兼容旧版本写入的 "enabled" 字段（已由全局功能开关取代，直接忽略）。
type fileSettings struct {
	Settings
	LegacyEnabled *bool `json:"enabled,omitempty"`
}

type persisted struct {
	Version  int          `json:"version"`
	Settings fileSettings `json:"settings"`
	Sites    []Site       `json:"sites"`
}

func readConfig(path string) (Settings, []Site, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return Settings{}, nil, nil
	}
	if err != nil {
		return Settings{}, nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return Settings{}, nil, err
	}
	if info.Size() > maxConfigBytes {
		return Settings{}, nil, errors.New("反向代理配置文件过大")
	}
	var saved persisted
	decoder := json.NewDecoder(io.LimitReader(f, maxConfigBytes))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&saved); err != nil {
		return Settings{}, nil, err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return Settings{}, nil, errors.New("配置文件包含额外数据")
	}
	if saved.Version != 1 || len(saved.Sites) > maxSites {
		return Settings{}, nil, errors.New("配置版本或站点数量无效")
	}
	if err := saved.Settings.Settings.normalize(false); err != nil {
		return Settings{}, nil, err
	}
	ids := make(map[string]bool)
	for i := range saved.Sites {
		site := &saved.Sites[i]
		if !validID(site.ID) || ids[site.ID] {
			return Settings{}, nil, errors.New("配置包含无效或重复的站点 ID")
		}
		ids[site.ID] = true
		if err := site.normalize(false); err != nil {
			return Settings{}, nil, fmt.Errorf("站点 %q: %w", site.Name, err)
		}
	}
	return saved.Settings.Settings, saved.Sites, nil
}

func validID(id string) bool {
	if len(id) != 24 {
		return false
	}
	for _, c := range id {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func writeConfig(path string, settings Settings, sites []Site) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".proxy-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	_ = tmp.Chmod(0600) // Windows 上只影响只读位，失败不致命。
	if sites == nil {
		sites = []Site{}
	}
	encoder := json.NewEncoder(tmp)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(persisted{Version: 1, Settings: fileSettings{Settings: settings}, Sites: sites}); err != nil {
		return err
	}
	info, err := tmp.Stat()
	if err != nil {
		return err
	}
	if info.Size() > maxConfigBytes {
		return errors.New("反向代理配置文件过大")
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
