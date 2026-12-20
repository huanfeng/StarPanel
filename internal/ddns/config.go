package ddns

import (
	"bytes"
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

	"starpanel/internal/publish"
)

const (
	maxTasks       = 32
	maxDomains     = 16
	maxConfigBytes = 4 << 20

	defaultInterval = 300
	minInterval     = 30
	maxInterval     = 86400
)

// 内置的公网 IP 查询地址，按协议族分开，按顺序尝试，第一个返回合法公网地址的即采用。
// 均为国内可直连、实测可用的服务，返回纯文本 IP。
var (
	defaultIPv4URLs = []string{
		"https://ipv4.ddnspod.com",
		"https://ip.3322.net",
		"https://4.ipw.cn",
	}
	defaultIPv6URLs = []string{
		"https://ipv6.ddnspod.com",
	}
)

// DefaultHTTPURLs 返回某个协议族（ipv4 / ipv6）的内置查询地址副本。
func DefaultHTTPURLs(version string) []string {
	if version == "ipv6" {
		return slices.Clone(defaultIPv6URLs)
	}
	return slices.Clone(defaultIPv4URLs)
}

// Task 是持久化的 DDNS 任务。
type Task struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Enabled   bool     `json:"enabled"`
	Provider  string   `json:"provider"`
	IPVersion string   `json:"ip_version"`
	Domains   []string `json:"domains"`
	Interval  int      `json:"interval_seconds"`
	Source    Source   `json:"source"`
	// Account 是所用 DNS 账号的 ID（Cloudflare 等需要凭据的服务商），凭据保存在账号里。
	Account    string           `json:"account,omitempty"`
	Cloudflare CloudflareConfig `json:"cloudflare"`
	Webhook    WebhookConfig    `json:"webhook"`
}

type Source struct {
	Type      string `json:"type"`
	Interface string `json:"interface,omitempty"`
	// Pick 是网卡有多个公网地址时的选择方式：空为智能选择（稳定地址优先），
	// index 取第 Index 个（从 1 开始，顺序同智能选择），match 取第一个匹配 Match 的地址。
	Pick     string   `json:"pick,omitempty"`
	Index    int      `json:"index,omitempty"`
	Match    []string `json:"match,omitempty"`
	HTTPURLs []string `json:"http_urls,omitempty"`
	RuleID   string   `json:"rule_id,omitempty"`
}

type CloudflareConfig struct {
	ZoneID  string `json:"zone_id,omitempty"`
	TTL     int    `json:"ttl,omitempty"`
	Proxied bool   `json:"proxied,omitempty"`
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
	Account    string           `json:"account,omitempty"`
	Cloudflare PublicCloudflare `json:"cloudflare"`
	Webhook    PublicWebhook    `json:"webhook"`
}

type PublicCloudflare struct {
	ZoneID   string   `json:"zone_id,omitempty"`
	TTL      int      `json:"ttl,omitempty"`
	Proxied  bool     `json:"proxied,omitempty"`
	SRVNames []string `json:"srv_names,omitempty"`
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
		Domains: slices.Clone(t.Domains), Interval: t.Interval, Source: t.Source, Account: t.Account,
		Cloudflare: PublicCloudflare{
			ZoneID: t.Cloudflare.ZoneID,
			TTL:    t.Cloudflare.TTL, Proxied: t.Cloudflare.Proxied, SRVNames: t.Cloudflare.SRVNames,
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
	t.Cloudflare.SRVNames = slices.Clone(t.Cloudflare.SRVNames)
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

// secrets 返回任务自身需要在日志和错误信息中脱敏的密文（账号凭据由账号提供）。
func (t Task) secrets() []string {
	var result []string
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
	t.Account = strings.TrimSpace(t.Account)
	switch t.Provider {
	case "cloudflare":
		t.Webhook = WebhookConfig{}
		if t.Account == "" {
			return errors.New("请选择 Cloudflare 账号")
		}
		return t.normalizeCloudflare()
	default:
		t.Cloudflare = CloudflareConfig{}
		t.Account = ""
		return t.normalizeWebhook()
	}
}

// MaxPickIndex 和 MaxMatchPatterns 限制网卡地址选择的配置规模。
const (
	MaxPickIndex     = 16
	MaxMatchPatterns = 8
)

func (s *Source) normalizePick() error {
	s.Pick = strings.ToLower(strings.TrimSpace(s.Pick))
	if s.Pick == "smart" {
		s.Pick = ""
	}
	match := make([]string, 0, len(s.Match))
	for _, raw := range s.Match {
		if raw = strings.TrimSpace(raw); raw != "" && !slices.Contains(match, raw) {
			match = append(match, raw)
		}
	}
	switch s.Pick {
	case "":
		s.Index, s.Match = 0, nil
	case "index":
		if s.Index < 1 || s.Index > MaxPickIndex {
			return fmt.Errorf("地址序号须为 1 到 %d", MaxPickIndex)
		}
		s.Match = nil
	case "match":
		if len(match) == 0 || len(match) > MaxMatchPatterns {
			return fmt.Errorf("请填写 1 到 %d 条地址匹配规则", MaxMatchPatterns)
		}
		for _, raw := range match {
			if _, err := parsePattern(raw); err != nil {
				return err
			}
		}
		s.Index, s.Match = 0, match
	default:
		return errors.New("地址选择方式必须为智能、按序号或按匹配规则")
	}
	return nil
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
		if err := s.normalizePick(); err != nil {
			return err
		}
	case "rule":
		if s.RuleID == "" {
			return errors.New("规则来源需要选择规则")
		}
		if t.IPVersion != "ipv4" {
			return errors.New("规则来源（STUN 映射）仅支持 IPv4")
		}
		s.HTTPURLs, s.Interface = nil, ""
		s.Pick, s.Index, s.Match = "", 0, nil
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
		s.Pick, s.Index, s.Match = "", 0, nil
	default:
		return errors.New("IP 来源必须为 interface、http 或 rule")
	}
	return nil
}

func (t *Task) normalizeCloudflare() error {
	c := &t.Cloudflare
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

const configVersion = 2

// persisted 是配置文件格式（v2）：账号与任务分开保存，任务按 ID 引用账号。
type persisted struct {
	Version  int       `json:"version"`
	Accounts []Account `json:"accounts"`
	Tasks    []Task    `json:"tasks"`
}

// legacyTask 是 v1 的任务格式：Cloudflare API Token 直接存在任务里。
type legacyTask struct {
	Task
	Cloudflare struct {
		CloudflareConfig
		APIToken *string `json:"api_token,omitempty"`
	} `json:"cloudflare"`
}

type legacyPersisted struct {
	Version int          `json:"version"`
	Tasks   []legacyTask `json:"tasks"`
}

// migrateLegacy 把 v1 任务里的 Token 提取为账号：相同 Token 只建一个账号。
func migrateLegacy(old []legacyTask) ([]Account, []Task) {
	var accounts []Account
	tasks := make([]Task, 0, len(old))
	for _, item := range old {
		task := item.Task
		task.Cloudflare = item.Cloudflare.CloudflareConfig
		if task.Provider == "cloudflare" && item.Cloudflare.APIToken != nil {
			token := strings.TrimSpace(*item.Cloudflare.APIToken)
			i := slices.IndexFunc(accounts, func(a Account) bool { return *a.APIToken == token })
			if i < 0 {
				name := "Cloudflare"
				if len(accounts) > 0 {
					name = fmt.Sprintf("Cloudflare %d", len(accounts)+1)
				}
				accounts = append(accounts, Account{ID: newID(), Name: name, Provider: "cloudflare", APIToken: &token})
				i = len(accounts) - 1
			}
			task.Account = accounts[i].ID
		}
		tasks = append(tasks, task)
	}
	return accounts, tasks
}

func validID(id string, seen map[string]bool) bool {
	if _, err := hex.DecodeString(id); err != nil || len(id) != 24 || id != strings.ToLower(id) || seen[id] {
		return false
	}
	seen[id] = true
	return true
}

// readConfig 读取账号与任务；migrated 为 true 表示读到的是 v1 格式，调用方应写回 v2。
func readConfig(path string) (accounts []Account, tasks []Task, migrated bool, err error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, false, nil
	}
	if err != nil {
		return nil, nil, false, err
	}
	if len(data) > maxConfigBytes {
		return nil, nil, false, errors.New("DDNS 配置文件过大")
	}
	var peek struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(data, &peek); err != nil {
		return nil, nil, false, err
	}
	switch peek.Version {
	case 1:
		var old legacyPersisted
		if err := decodeStrict(data, &old); err != nil {
			return nil, nil, false, err
		}
		accounts, tasks = migrateLegacy(old.Tasks)
		migrated = true
	case configVersion:
		var saved persisted
		if err := decodeStrict(data, &saved); err != nil {
			return nil, nil, false, err
		}
		accounts, tasks = saved.Accounts, saved.Tasks
	default:
		return nil, nil, false, errors.New("DDNS 配置版本无效")
	}
	if len(tasks) > maxTasks || len(accounts) > maxAccounts {
		return nil, nil, false, errors.New("DDNS 任务或账号数量超出上限")
	}
	ids := make(map[string]bool)
	for i := range accounts {
		account := &accounts[i]
		if !validID(account.ID, ids) {
			return nil, nil, false, errors.New("配置包含无效或重复的账号 ID")
		}
		if err := account.normalize(); err != nil {
			return nil, nil, false, fmt.Errorf("账号 %q: %w", account.Name, err)
		}
	}
	for i := range tasks {
		task := &tasks[i]
		if !validID(task.ID, ids) {
			return nil, nil, false, errors.New("配置包含无效或重复的任务 ID")
		}
		if err := task.normalize(nil, false); err != nil {
			return nil, nil, false, fmt.Errorf("任务 %q: %w", task.Name, err)
		}
		if err := checkTaskAccount(*task, accounts); err != nil {
			return nil, nil, false, fmt.Errorf("任务 %q: %w", task.Name, err)
		}
	}
	return accounts, tasks, migrated, nil
}

func decodeStrict(data []byte, out any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("配置文件包含额外数据")
	}
	return nil
}

func writeConfig(path string, accounts []Account, tasks []Task) error {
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
	if accounts == nil {
		accounts = []Account{}
	}
	if tasks == nil {
		tasks = []Task{}
	}
	encoder := json.NewEncoder(tmp)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(persisted{Version: configVersion, Accounts: accounts, Tasks: tasks}); err != nil {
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
