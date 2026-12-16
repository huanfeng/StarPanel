package ddns

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"easypanel/internal/publish"
)

const (
	maxTasks       = 32
	maxDomains     = 16
	maxConfigBytes = 4 << 20

	defaultInterval = 300
	minInterval     = 30
	maxInterval     = 86400
)

// 默认的公网 IP 查询地址：均按请求使用的 IP 协议族返回调用方地址。
var defaultHTTPURLs = []string{
	"https://api64.ipify.org",
	"https://icanhazip.com",
	"https://ifconfig.me/ip",
}

// Task 是持久化的 DDNS 任务。
type Task struct {
	ID         string           `json:"id"`
	Name       string           `json:"name"`
	Enabled    bool             `json:"enabled"`
	Provider   string           `json:"provider"`
	IPVersion  string           `json:"ip_version"`
	Domains    []string         `json:"domains"`
	Interval   int              `json:"interval_seconds"`
	Source     Source           `json:"source"`
	Cloudflare CloudflareConfig `json:"cloudflare"`
	Webhook    WebhookConfig    `json:"webhook"`
}

type Source struct {
	Type      string   `json:"type"`
	Interface string   `json:"interface,omitempty"`
	HTTPURLs  []string `json:"http_urls,omitempty"`
	RuleID    string   `json:"rule_id,omitempty"`
}

type CloudflareConfig struct {
	APIToken *string `json:"api_token,omitempty"`
	ZoneID   string  `json:"zone_id,omitempty"`
	TTL      int     `json:"ttl,omitempty"`
	Proxied  bool    `json:"proxied,omitempty"`
	// SRVNames 为要同步的 SRV 记录名（如 _http._tcp.home.example.com），仅在来源为 STUN 规则时可用：
	// 记录目标为任务的第一个域名，端口为 STUN 映射端口（对应 Lucky 用 STUN 变量更新 SRV）。
	SRVNames []string `json:"srv_names,omitempty"`
}

// WebhookConfig 与 rules.Rule 中的 webhook_* 字段同构。
type WebhookConfig struct {
	URL                  string             `json:"url,omitempty"`
	Method               string             `json:"method,omitempty"`
	Body                 string             `json:"body,omitempty"`
	BearerToken          *string            `json:"bearer_token,omitempty"`
	Headers              *map[string]string `json:"headers,omitempty"`
	Retries              int                `json:"retries,omitempty"`
	RetryIntervalSeconds int                `json:"retry_interval_seconds,omitempty"`
	TimeoutSeconds       int                `json:"timeout_seconds,omitempty"`
	RetryStrategy        string             `json:"retry_strategy,omitempty"`
	SuccessStatuses      string             `json:"success_statuses,omitempty"`
	SuccessContains      string             `json:"success_contains,omitempty"`
}

// PublicTask 是对外展示的任务，不含任何密文。
type PublicTask struct {
	ID         string           `json:"id"`
	Name       string           `json:"name"`
	Enabled    bool             `json:"enabled"`
	Provider   string           `json:"provider"`
	IPVersion  string           `json:"ip_version"`
	Domains    []string         `json:"domains"`
	Interval   int              `json:"interval_seconds"`
	Source     Source           `json:"source"`
	Cloudflare PublicCloudflare `json:"cloudflare"`
	Webhook    PublicWebhook    `json:"webhook"`
}

type PublicCloudflare struct {
	APITokenSet bool     `json:"api_token_set"`
	ZoneID      string   `json:"zone_id,omitempty"`
	TTL         int      `json:"ttl,omitempty"`
	Proxied     bool     `json:"proxied,omitempty"`
	SRVNames    []string `json:"srv_names,omitempty"`
}

type PublicWebhook struct {
	URL                  string   `json:"url,omitempty"`
	Method               string   `json:"method,omitempty"`
	Body                 string   `json:"body,omitempty"`
	BearerTokenSet       bool     `json:"bearer_token_set,omitempty"`
	HeaderNames          []string `json:"header_names,omitempty"`
	Retries              int      `json:"retries,omitempty"`
	RetryIntervalSeconds int      `json:"retry_interval_seconds,omitempty"`
	TimeoutSeconds       int      `json:"timeout_seconds,omitempty"`
	RetryStrategy        string   `json:"retry_strategy,omitempty"`
	SuccessStatuses      string   `json:"success_statuses,omitempty"`
	SuccessContains      string   `json:"success_contains,omitempty"`
}

func (t Task) public() PublicTask {
	p := PublicTask{
		ID: t.ID, Name: t.Name, Enabled: t.Enabled, Provider: t.Provider, IPVersion: t.IPVersion,
		Domains: slices.Clone(t.Domains), Interval: t.Interval, Source: t.Source,
		Cloudflare: PublicCloudflare{
			APITokenSet: t.Cloudflare.APIToken != nil, ZoneID: t.Cloudflare.ZoneID,
			TTL: t.Cloudflare.TTL, Proxied: t.Cloudflare.Proxied, SRVNames: t.Cloudflare.SRVNames,
		},
		Webhook: PublicWebhook{
			URL: t.Webhook.URL, Method: t.Webhook.Method, Body: t.Webhook.Body,
			BearerTokenSet: t.Webhook.BearerToken != nil, Retries: t.Webhook.Retries,
			RetryIntervalSeconds: t.Webhook.RetryIntervalSeconds, TimeoutSeconds: t.Webhook.TimeoutSeconds,
			RetryStrategy: t.Webhook.RetryStrategy, SuccessStatuses: t.Webhook.SuccessStatuses,
			SuccessContains: t.Webhook.SuccessContains,
		},
	}
	p.Source.HTTPURLs = slices.Clone(t.Source.HTTPURLs)
	if t.Webhook.Headers != nil {
		for name := range *t.Webhook.Headers {
			p.Webhook.HeaderNames = append(p.Webhook.HeaderNames, name)
		}
		slices.Sort(p.Webhook.HeaderNames)
	}
	return p
}

// clone 深拷贝可变字段，避免调用方与管理器共享底层数组或 map。
func (t Task) clone() Task {
	t.Domains = slices.Clone(t.Domains)
	t.Source.HTTPURLs = slices.Clone(t.Source.HTTPURLs)
	if t.Cloudflare.APIToken != nil {
		v := *t.Cloudflare.APIToken
		t.Cloudflare.APIToken = &v
	}
	if t.Webhook.BearerToken != nil {
		v := *t.Webhook.BearerToken
		t.Webhook.BearerToken = &v
	}
	if t.Webhook.Headers != nil {
		h := make(map[string]string, len(*t.Webhook.Headers))
		for k, v := range *t.Webhook.Headers {
			h[k] = v
		}
		t.Webhook.Headers = &h
	}
	return t
}

// secrets 返回需要在日志和错误信息中脱敏的全部密文。
func (t Task) secrets() []string {
	var result []string
	if t.Cloudflare.APIToken != nil {
		result = append(result, *t.Cloudflare.APIToken)
	}
	if t.Webhook.BearerToken != nil {
		result = append(result, *t.Webhook.BearerToken)
	}
	if t.Webhook.Headers != nil {
		for _, v := range *t.Webhook.Headers {
			result = append(result, v)
		}
	}
	return result
}

// preserveSecrets 在更新未提交密文时保留旧值（语义同 rules.preserveWebhookSecrets）。
func (t *Task) preserveSecrets(old Task) {
	if t.Provider == "cloudflare" && old.Provider == "cloudflare" && t.Cloudflare.APIToken == nil {
		t.Cloudflare.APIToken = old.Cloudflare.APIToken
	}
	if t.Provider == "webhook" && old.Provider == "webhook" &&
		publish.NormalizeWebhookURL(t.Webhook.URL) == old.Webhook.URL {
		if t.Webhook.BearerToken == nil {
			t.Webhook.BearerToken = old.Webhook.BearerToken
		}
		if t.Webhook.Headers == nil {
			t.Webhook.Headers = old.Webhook.Headers
		}
	}
}

// normalize 校验并规范化任务。ifaces 为 nil 时不检查网卡是否存在（用于加载已保存配置）。
func (t *Task) normalize(ifaces []NetInterface, checkInterface bool) error {
	t.Name = strings.TrimSpace(t.Name)
	t.Provider = strings.ToLower(strings.TrimSpace(t.Provider))
	t.IPVersion = strings.ToLower(strings.TrimSpace(t.IPVersion))
	if t.IPVersion == "" {
		t.IPVersion = "ipv4"
	}
	if t.Interval == 0 {
		t.Interval = defaultInterval
	}
	if t.Name == "" || len(t.Name) > 128 {
		return errors.New("任务名称不能为空或超过 128 字节")
	}
	if t.Provider != "cloudflare" && t.Provider != "webhook" {
		return errors.New("服务商必须为 Cloudflare 或 Webhook")
	}
	if t.IPVersion != "ipv4" && t.IPVersion != "ipv6" && t.IPVersion != "both" {
		return errors.New("IP 版本必须为 ipv4、ipv6 或 both")
	}
	if t.Interval < minInterval || t.Interval > maxInterval {
		return fmt.Errorf("检测间隔需为 %d 到 %d 秒", minInterval, maxInterval)
	}
	domains, err := normalizeDomains(t.Domains, t.Provider == "cloudflare")
	if err != nil {
		return err
	}
	t.Domains = domains
	if err := t.normalizeSource(ifaces, checkInterface); err != nil {
		return err
	}
	switch t.Provider {
	case "cloudflare":
		t.Webhook = WebhookConfig{}
		return t.normalizeCloudflare()
	default:
		t.Cloudflare = CloudflareConfig{}
		return t.normalizeWebhook()
	}
}

func (t *Task) normalizeSource(ifaces []NetInterface, checkInterface bool) error {
	s := &t.Source
	s.Type = strings.ToLower(strings.TrimSpace(s.Type))
	if s.Type == "" {
		s.Type = "http"
	}
	s.Interface = strings.TrimSpace(s.Interface)
	s.RuleID = strings.TrimSpace(s.RuleID)
	switch s.Type {
	case "interface":
		if s.Interface == "" {
			return errors.New("网卡来源需要选择网卡")
		}
		if checkInterface && !slices.ContainsFunc(ifaces, func(i NetInterface) bool { return i.Name == s.Interface }) {
			return fmt.Errorf("本机不存在网卡 %q", s.Interface)
		}
		s.HTTPURLs, s.RuleID = nil, ""
	case "rule":
		if s.RuleID == "" {
			return errors.New("规则来源需要选择规则")
		}
		if t.IPVersion != "ipv4" {
			return errors.New("规则来源（STUN 映射）仅支持 IPv4")
		}
		s.HTTPURLs, s.Interface = nil, ""
	case "http":
		urls := make([]string, 0, len(s.HTTPURLs))
		for _, raw := range s.HTTPURLs {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			u, err := url.Parse(raw)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
				u.User != nil || u.Fragment != "" || len(raw) > 2048 {
				return fmt.Errorf("无效的 IP 查询地址 %q", raw)
			}
			if slices.Contains(urls, raw) {
				continue
			}
			urls = append(urls, raw)
		}
		if len(urls) > 8 {
			return errors.New("最多配置 8 个 IP 查询地址")
		}
		s.HTTPURLs = urls
		s.Interface, s.RuleID = "", ""
	default:
		return errors.New("IP 来源必须为 interface、http 或 rule")
	}
	return nil
}

func (t *Task) normalizeCloudflare() error {
	c := &t.Cloudflare
	if c.APIToken != nil {
		token := strings.TrimSpace(*c.APIToken)
		if token == "" {
			c.APIToken = nil
		} else {
			c.APIToken = &token
		}
	}
	if c.APIToken == nil {
		return errors.New("Cloudflare 需要填写 API Token")
	}
	if len(*c.APIToken) > 512 || !printableToken(*c.APIToken) {
		return errors.New("Cloudflare API Token 无效")
	}
	c.ZoneID = strings.ToLower(strings.TrimSpace(c.ZoneID))
	if c.ZoneID != "" {
		if _, err := hex.DecodeString(c.ZoneID); err != nil || len(c.ZoneID) != 32 {
			return errors.New("Cloudflare Zone ID 应为 32 位十六进制字符串")
		}
	}
	if c.TTL == 0 {
		c.TTL = 1
	}
	if c.TTL != 1 && (c.TTL < 60 || c.TTL > 86400) {
		return errors.New("Cloudflare TTL 需为 1（自动）或 60 到 86400 秒")
	}
	if c.Proxied {
		// 开启代理后 Cloudflare 强制使用自动 TTL。
		c.TTL = 1
	}
	return t.normalizeSRV()
}

const maxSRVNames = 8

// srvName 匹配 _服务._协议.主机名，例如 _minecraft._tcp.mc.example.com。
var srvName = regexp.MustCompile(`^_[a-z0-9][a-z0-9-]{0,61}\._(tcp|udp|tls)\.(.+)$`)

func (t *Task) normalizeSRV() error {
	c := &t.Cloudflare
	names := make([]string, 0, len(c.SRVNames))
	for _, raw := range c.SRVNames {
		name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if name == "" || slices.Contains(names, name) {
			continue
		}
		match := srvName.FindStringSubmatch(name)
		if match == nil || len(name) > 253 || !validDomain(match[2], false) {
			return fmt.Errorf("SRV 记录名 %q 无效，格式如 _http._tcp.home.example.com", raw)
		}
		names = append(names, name)
	}
	if len(names) > maxSRVNames {
		return fmt.Errorf("最多配置 %d 条 SRV 记录", maxSRVNames)
	}
	if len(names) > 0 && t.Source.Type != "rule" {
		return errors.New("SRV 记录需要 STUN 规则作为 IP 来源，以获得映射端口")
	}
	if len(names) > 0 && strings.HasPrefix(t.Domains[0], "*.") {
		return errors.New("SRV 记录的目标是第一个域名，第一个域名不能是通配符")
	}
	c.SRVNames = nil
	if len(names) > 0 {
		c.SRVNames = names
	}
	return nil
}

func printableToken(s string) bool {
	for _, b := range []byte(s) {
		if b <= ' ' || b >= 127 {
			return false
		}
	}
	return true
}

func (t *Task) normalizeWebhook() error {
	w := &t.Webhook
	w.URL = publish.NormalizeWebhookURL(w.URL)
	if w.URL == "" {
		return errors.New("Webhook 需要填写 URL")
	}
	if strings.TrimSpace(w.Method) == "" {
		w.Method = "GET"
	}
	if w.BearerToken != nil && *w.BearerToken == "" {
		w.BearerToken = nil
	}
	if w.Headers != nil && len(*w.Headers) == 0 {
		w.Headers = nil
	}
	// DDNS 的通用 Webhook 保持仅 HTTPS；放宽到内网 HTTP 只针对 STUN 规则的 Webhook。
	if !strings.HasPrefix(strings.ToLower(w.URL), "https://") {
		return errors.New("Webhook 地址模板必须是有效的 HTTPS URL")
	}
	pw := w.toPublish()
	if err := pw.Normalize(); err != nil {
		return err
	}
	w.URL, w.Method, w.Body = pw.URL, pw.Method, pw.Body
	w.RetryIntervalSeconds, w.TimeoutSeconds = pw.RetryIntervalSeconds, pw.TimeoutSeconds
	w.RetryStrategy, w.SuccessStatuses = pw.RetryStrategy, pw.SuccessStatuses
	if pw.BearerToken != "" {
		w.BearerToken = &pw.BearerToken
	}
	if len(pw.Headers) != 0 {
		w.Headers = &pw.Headers
	} else {
		w.Headers = nil
	}
	return nil
}

func (w WebhookConfig) toPublish() publish.Webhook {
	p := publish.Webhook{
		URL: w.URL, Method: w.Method, Body: w.Body, Retries: w.Retries,
		RetryIntervalSeconds: w.RetryIntervalSeconds, RetryStrategy: w.RetryStrategy,
		TimeoutSeconds: w.TimeoutSeconds, SuccessStatuses: w.SuccessStatuses, SuccessContains: w.SuccessContains,
	}
	if w.BearerToken != nil {
		p.BearerToken = *w.BearerToken
	}
	if w.Headers != nil {
		// 复制一份：发送时会就地替换模板变量。
		p.Headers = make(map[string]string, len(*w.Headers))
		for k, v := range *w.Headers {
			p.Headers[k] = v
		}
	}
	return p
}

func normalizeDomains(list []string, allowWildcard bool) ([]string, error) {
	result := make([]string, 0, len(list))
	for _, raw := range list {
		domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if domain == "" {
			continue
		}
		if !validDomain(domain, allowWildcard) {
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

func validDomain(domain string, allowWildcard bool) bool {
	host := domain
	if allowWildcard {
		host = strings.TrimPrefix(host, "*.")
	}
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
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return false
			}
		}
	}
	// 顶级域不应全为数字，避免把 IP 或数字串当成域名。
	last := labels[len(labels)-1]
	return strings.Trim(last, "0123456789") != ""
}

type persistedTasks struct {
	Version int    `json:"version"`
	Tasks   []Task `json:"tasks"`
}

func readTasks(path string) ([]Task, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > maxConfigBytes {
		return nil, errors.New("DDNS 配置文件过大")
	}
	var saved persistedTasks
	decoder := json.NewDecoder(io.LimitReader(f, maxConfigBytes))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&saved); err != nil {
		return nil, err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, errors.New("配置文件包含额外数据")
	}
	if saved.Version != 1 || len(saved.Tasks) > maxTasks {
		return nil, errors.New("配置版本或任务数量无效")
	}
	ids := make(map[string]bool)
	for i := range saved.Tasks {
		task := &saved.Tasks[i]
		if _, err := hex.DecodeString(task.ID); err != nil || len(task.ID) != 24 ||
			task.ID != strings.ToLower(task.ID) || ids[task.ID] {
			return nil, errors.New("配置包含无效或重复的任务 ID")
		}
		ids[task.ID] = true
		if err := task.normalize(nil, false); err != nil {
			return nil, fmt.Errorf("任务 %q: %w", task.Name, err)
		}
	}
	return saved.Tasks, nil
}

func writeTasks(path string, all []Task) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".ddns-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	_ = tmp.Chmod(0600) // Windows 上只影响只读位，失败不致命。
	encoder := json.NewEncoder(tmp)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(persistedTasks{Version: 1, Tasks: all}); err != nil {
		return err
	}
	info, err := tmp.Stat()
	if err != nil {
		return err
	}
	if info.Size() > maxConfigBytes {
		return errors.New("DDNS 配置文件过大")
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
