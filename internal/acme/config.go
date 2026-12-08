package acme

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	maxCerts       = 32
	maxDomains     = 16
	maxConfigBytes = 4 << 20

	defaultRenewBeforeDays = 30
	minRenewBeforeDays     = 7
	maxRenewBeforeDays     = 60
	defaultCheckHours      = 12
	maxCheckHours          = 168

	CALetsEncrypt        = "letsencrypt"
	CALetsEncryptStaging = "letsencrypt_staging"
	CACustom             = "custom"

	ChallengeHTTP01 = "http-01"
	ChallengeDNS01  = "dns-01"

	DNSCloudflare = "cloudflare"

	directoryLetsEncrypt        = "https://acme-v02.api.letsencrypt.org/directory"
	directoryLetsEncryptStaging = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

// Settings 是全局 ACME 设置。CloudflareToken 为保密字段：
// nil 表示保持原值，空字符串表示清除。
type Settings struct {
	Enabled            bool    `json:"enabled"`
	Email              string  `json:"email"`
	AcceptTOS          bool    `json:"accept_tos"`
	CA                 string  `json:"ca"`
	DirectoryURL       string  `json:"directory_url,omitempty"`
	DNSProvider        string  `json:"dns_provider"`
	CloudflareToken    *string `json:"cloudflare_token,omitempty"`
	RenewBeforeDays    int     `json:"renew_before_days"`
	CheckIntervalHours int     `json:"check_interval_hours"`
}

// PublicSettings 是对外展示的设置，不含密文。
type PublicSettings struct {
	Enabled            bool   `json:"enabled"`
	Email              string `json:"email"`
	AcceptTOS          bool   `json:"accept_tos"`
	CA                 string `json:"ca"`
	DirectoryURL       string `json:"directory_url,omitempty"`
	DNSProvider        string `json:"dns_provider"`
	CloudflareTokenSet bool   `json:"cloudflare_token_set"`
	RenewBeforeDays    int    `json:"renew_before_days"`
	CheckIntervalHours int    `json:"check_interval_hours"`
}

func (s Settings) public() PublicSettings {
	return PublicSettings{
		Enabled: s.Enabled, Email: s.Email, AcceptTOS: s.AcceptTOS, CA: s.CA, DirectoryURL: s.DirectoryURL,
		DNSProvider: s.DNSProvider, CloudflareTokenSet: s.CloudflareToken != nil,
		RenewBeforeDays: s.RenewBeforeDays, CheckIntervalHours: s.CheckIntervalHours,
	}
}

func (s Settings) clone() Settings {
	if s.CloudflareToken != nil {
		v := *s.CloudflareToken
		s.CloudflareToken = &v
	}
	return s
}

func (s Settings) secrets() []string {
	if s.CloudflareToken != nil && *s.CloudflareToken != "" {
		return []string{*s.CloudflareToken}
	}
	return nil
}

// directory 返回 ACME 目录地址。
func (s Settings) directory() string {
	switch s.CA {
	case CALetsEncryptStaging:
		return directoryLetsEncryptStaging
	case CACustom:
		return s.DirectoryURL
	default:
		return directoryLetsEncrypt
	}
}

// preserveSecrets 在更新未提交密文时保留旧值。
func (s *Settings) preserveSecrets(old Settings) {
	if s.CloudflareToken == nil {
		s.CloudflareToken = old.CloudflareToken
	}
}

func (s *Settings) normalize(allowInsecureDirectory bool) error {
	s.Email = strings.TrimSpace(s.Email)
	s.CA = strings.ToLower(strings.TrimSpace(s.CA))
	if s.CA == "" {
		s.CA = CALetsEncrypt
	}
	s.DNSProvider = strings.ToLower(strings.TrimSpace(s.DNSProvider))
	if s.DNSProvider == "" {
		s.DNSProvider = DNSCloudflare
	}
	if s.RenewBeforeDays == 0 {
		s.RenewBeforeDays = defaultRenewBeforeDays
	}
	if s.CheckIntervalHours == 0 {
		s.CheckIntervalHours = defaultCheckHours
	}
	if s.RenewBeforeDays < minRenewBeforeDays || s.RenewBeforeDays > maxRenewBeforeDays {
		return fmt.Errorf("提前续期天数需为 %d 到 %d", minRenewBeforeDays, maxRenewBeforeDays)
	}
	if s.CheckIntervalHours < 1 || s.CheckIntervalHours > maxCheckHours {
		return fmt.Errorf("检查间隔需为 1 到 %d 小时", maxCheckHours)
	}
	if s.DNSProvider != DNSCloudflare {
		return errors.New("DNS 服务商目前仅支持 cloudflare")
	}
	switch s.CA {
	case CALetsEncrypt, CALetsEncryptStaging:
		s.DirectoryURL = ""
	case CACustom:
		s.DirectoryURL = strings.TrimSpace(s.DirectoryURL)
		u, err := url.Parse(s.DirectoryURL)
		if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" || len(s.DirectoryURL) > 2048 {
			return errors.New("自定义 CA 的目录地址无效")
		}
		if u.Scheme != "https" && !(allowInsecureDirectory && u.Scheme == "http") {
			return errors.New("自定义 CA 的目录地址必须使用 https")
		}
	default:
		return errors.New("CA 必须为 letsencrypt、letsencrypt_staging 或 custom")
	}
	if s.Email != "" && !validEmail(s.Email) {
		return errors.New("邮箱地址无效")
	}
	if s.CloudflareToken != nil {
		token := strings.TrimSpace(*s.CloudflareToken)
		if token == "" {
			s.CloudflareToken = nil
		} else {
			if len(token) > 512 || !printableToken(token) {
				return errors.New("Cloudflare API Token 无效")
			}
			s.CloudflareToken = &token
		}
	}
	if s.Enabled {
		if s.Email == "" {
			return errors.New("启用 ACME 需要填写邮箱")
		}
		if !s.AcceptTOS {
			return errors.New("启用 ACME 需要同意证书颁发机构的服务条款")
		}
	}
	return nil
}

func validEmail(s string) bool {
	if len(s) > 254 {
		return false
	}
	a, err := mail.ParseAddress(s)
	if err != nil || a.Address != s || a.Name != "" {
		return false
	}
	_, domain, _ := strings.Cut(s, "@")
	return strings.Contains(domain, ".")
}

func printableToken(s string) bool {
	for _, b := range []byte(s) {
		if b <= ' ' || b >= 127 {
			return false
		}
	}
	return true
}

// Certificate 是一条自动证书配置。
type Certificate struct {
	ID        string   `json:"id"`
	Domains   []string `json:"domains"`
	Challenge string   `json:"challenge"`
	Enabled   bool     `json:"enabled"`
}

// PublicCertificate 是对外展示的证书配置（目前不含任何密文）。
type PublicCertificate struct {
	ID        string   `json:"id"`
	Domains   []string `json:"domains"`
	Challenge string   `json:"challenge"`
	Enabled   bool     `json:"enabled"`
}

func (c Certificate) public() PublicCertificate {
	return PublicCertificate{ID: c.ID, Domains: slices.Clone(c.Domains), Challenge: c.Challenge, Enabled: c.Enabled}
}

func (c Certificate) clone() Certificate {
	c.Domains = slices.Clone(c.Domains)
	return c
}

func (c *Certificate) normalize() error {
	c.Challenge = strings.ToLower(strings.TrimSpace(c.Challenge))
	if c.Challenge == "" {
		c.Challenge = ChallengeHTTP01
	}
	if c.Challenge != ChallengeHTTP01 && c.Challenge != ChallengeDNS01 {
		return errors.New("验证方式必须为 http-01 或 dns-01")
	}
	domains, err := normalizeDomains(c.Domains)
	if err != nil {
		return err
	}
	c.Domains = domains
	if c.Challenge == ChallengeHTTP01 {
		for _, d := range domains {
			if strings.HasPrefix(d, "*.") {
				return fmt.Errorf("通配符域名 %q 只能使用 dns-01 验证", d)
			}
		}
	}
	return nil
}

func normalizeDomains(list []string) ([]string, error) {
	result := make([]string, 0, len(list))
	for _, raw := range list {
		domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if domain == "" {
			continue
		}
		if !validDomain(domain) {
			return nil, fmt.Errorf("无效的域名 %q", raw)
		}
		if slices.Contains(result, domain) {
			return nil, fmt.Errorf("域名 %q 重复", domain)
		}
		result = append(result, domain)
	}
	if len(result) == 0 {
		return nil, errors.New("至少需要一个域名")
	}
	if len(result) > maxDomains {
		return nil, fmt.Errorf("最多配置 %d 个域名", maxDomains)
	}
	return result, nil
}

func validDomain(domain string) bool {
	host := strings.TrimPrefix(domain, "*.")
	if len(domain) > 253 || !strings.Contains(host, ".") {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			// ACME 不接受下划线主机名。
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return strings.Trim(labels[len(labels)-1], "0123456789") != ""
}

// certState 是需要跨重启保留的运行状态，用来遵守失败后的最短重试间隔。
type certState struct {
	LastAttempt time.Time `json:"last_attempt,omitzero"`
	LastError   string    `json:"last_error,omitempty"`
	Fails       int       `json:"fails,omitempty"`
	NextTry     time.Time `json:"next_try,omitzero"`
}

type persisted struct {
	Version  int                  `json:"version"`
	Settings Settings             `json:"settings"`
	Certs    []Certificate        `json:"certs"`
	State    map[string]certState `json:"state,omitempty"`
}

func newID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func validID(id string) bool {
	if len(id) != 24 || id != strings.ToLower(id) {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

func readConfig(path string, allowInsecure bool) (persisted, error) {
	empty := persisted{Version: 1}
	if err := empty.Settings.normalize(allowInsecure); err != nil {
		return empty, err
	}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return empty, nil
	}
	if err != nil {
		return empty, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return empty, err
	}
	if info.Size() > maxConfigBytes {
		return empty, errors.New("ACME 配置文件过大")
	}
	var saved persisted
	decoder := json.NewDecoder(io.LimitReader(f, maxConfigBytes))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&saved); err != nil {
		return empty, err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return empty, errors.New("配置文件包含额外数据")
	}
	if saved.Version != 1 || len(saved.Certs) > maxCerts {
		return empty, errors.New("配置版本或证书数量无效")
	}
	if err := saved.Settings.normalize(allowInsecure); err != nil {
		return empty, err
	}
	ids := make(map[string]bool)
	for i := range saved.Certs {
		c := &saved.Certs[i]
		if !validID(c.ID) || ids[c.ID] {
			return empty, errors.New("配置包含无效或重复的证书 ID")
		}
		ids[c.ID] = true
		if err := c.normalize(); err != nil {
			return empty, fmt.Errorf("证书 %s: %w", c.ID, err)
		}
	}
	for id := range saved.State {
		if !ids[id] {
			delete(saved.State, id)
		}
	}
	return saved, nil
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".acme-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	_ = tmp.Chmod(0600) // Windows 上只影响只读位，失败不致命。
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func writeConfig(path string, p persisted) error {
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	if len(data) > maxConfigBytes {
		return errors.New("ACME 配置文件过大")
	}
	return writeFileAtomic(path, data)
}
