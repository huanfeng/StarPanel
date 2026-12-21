package rules

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"starpanel/internal/publish"
)

// 转发并发上限：默认与 Lucky 一致的 1024，最多 4096。
const (
	DefaultMaxConnections = 1024
	MaxConnectionsLimit   = 4096
)

const (
	maxRules       = 64
	maxConfigBytes = 4 << 20
)

type Rule struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Enabled  bool   `json:"enabled"`
	Mode     string `json:"mode"`
	Protocol string `json:"protocol"`
	Listen   string `json:"listen"`
	// IPVersion 是转发规则监听的协议族：空（IPv4）、ipv6、dual（同一端口同时接收 IPv4 和 IPv6）。
	// STUN 规则只支持 IPv4。转发目标不受限制，可以把 IPv6 入站转给只有 IPv4 的内网服务。
	IPVersion              string             `json:"ip_version,omitempty"`
	Interface              string             `json:"interface"`
	Target                 string             `json:"target"`
	BindOnly               bool               `json:"bind_only"`
	STUNServers            []string           `json:"stun_servers"`
	KeepaliveURL           string             `json:"keepalive_url"`
	Interval               int                `json:"interval_seconds"`
	NATPMPGateway          string             `json:"natpmp_gateway"`
	FirewallAuto           bool               `json:"firewall_auto"`
	TLSCert                string             `json:"tls_cert"`
	TLSKey                 string             `json:"tls_key"`
	VerifyURL              string             `json:"verify_url"`
	VerifyDisabled         bool               `json:"verify_disabled"`
	PublicHost             string             `json:"public_host"`
	WebhookURL             string             `json:"webhook_url"`
	WebhookMethod          string             `json:"webhook_method,omitempty"`
	WebhookTrigger         string             `json:"webhook_trigger,omitempty"`
	WebhookBody            string             `json:"webhook_body,omitempty"`
	WebhookBearerToken     *string            `json:"webhook_bearer_token,omitempty"`
	WebhookHeaders         *map[string]string `json:"webhook_headers,omitempty"`
	WebhookRetries         int                `json:"webhook_retries,omitempty"`
	WebhookRetrySeconds    int                `json:"webhook_retry_interval_seconds,omitempty"`
	WebhookTimeout         int                `json:"webhook_timeout_seconds,omitempty"`
	WebhookRetryStrategy   string             `json:"webhook_retry_strategy,omitempty"`
	WebhookSuccessStatuses string             `json:"webhook_success_statuses,omitempty"`
	WebhookSuccess         string             `json:"webhook_success_contains,omitempty"`
	// WebhookCheckURL/WebhookCheckContains：可选的回读校验，确认接收方对外提供的内容已是当前地址。
	WebhookCheckURL      string `json:"webhook_check_url,omitempty"`
	WebhookCheckContains string `json:"webhook_check_contains,omitempty"`
	// UPnP 为 true 时请路由器把同号外部端口映射到监听端口；UPnPGateway 可选，指定网关 IPv4。
	UPnP        bool   `json:"upnp,omitempty"`
	UPnPGateway string `json:"upnp_gateway,omitempty"`
	// MaxConnections 限制 TCP 并发连接数或 UDP 会话数，0 表示默认值 1024。
	MaxConnections int `json:"max_connections,omitempty"`
	// WebhookGlobal 为 true 时使用全局 Webhook 模板，规则自身的 webhook_* 字段必须为空。
	WebhookGlobal bool `json:"webhook_global,omitempty"`
	// Script 在公网映射地址变化时用 sh -c（Windows 为 cmd /C）执行，留空不执行。
	Script string `json:"script,omitempty"`
}

func (r *Rule) normalize() error {
	r.Name = strings.TrimSpace(r.Name)
	r.Listen = strings.TrimSpace(r.Listen)
	r.IPVersion = strings.ToLower(strings.TrimSpace(r.IPVersion))
	if r.IPVersion == IPv4 {
		r.IPVersion = ""
	}
	if r.Listen == "" {
		// 留空表示自动：IPv4 用默认出口网卡的地址；IPv6 和双栈监听本机所有地址。端口随机。
		r.Listen = "0.0.0.0:0"
		if r.IPVersion != "" {
			r.Listen = "[::]:0"
		}
	}
	r.Interface = strings.TrimSpace(r.Interface)
	r.Target = strings.TrimSpace(r.Target)
	r.KeepaliveURL = strings.TrimSpace(r.KeepaliveURL)
	r.NATPMPGateway = strings.TrimSpace(r.NATPMPGateway)
	r.UPnPGateway = strings.TrimSpace(r.UPnPGateway)
	r.VerifyURL = strings.TrimSpace(r.VerifyURL)
	r.PublicHost = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.PublicHost), "."))
	if r.Mode == "" {
		r.Mode = "stun"
	}
	if r.Interval == 0 {
		r.Interval = 15
	}
	if r.Name == "" || len(r.Name) > 128 {
		return errors.New("规则名称不能为空或超过 128 字节")
	}
	if r.Protocol != "tcp" && r.Protocol != "udp" {
		return errors.New("协议必须为 TCP 或 UDP")
	}
	if r.Mode != "stun" && r.Mode != "forward" {
		return errors.New("规则类型必须为 STUN 或端口转发")
	}
	listen, err := netip.ParseAddrPort(r.Listen)
	switch r.IPVersion {
	case "":
		if err != nil || !listen.Addr().Is4() {
			return errors.New("监听地址必须是 IPv4:端口，留空表示自动")
		}
	case IPv6:
		if err != nil || !listen.Addr().Is6() || listen.Addr().Is4In6() || listen.Addr().Zone() != "" {
			return errors.New("监听地址必须是 [IPv6]:端口，留空表示本机所有 IPv6 地址")
		}
	case DualStack:
		if err != nil || listen.Addr() != netip.IPv6Unspecified() || r.Interface != "" {
			return errors.New("IPv4 + IPv6 双栈监听本机所有地址，只能填写端口（[::]:端口），不能指定网卡")
		}
	default:
		return errors.New("IP 版本必须为 IPv4、IPv6 或双栈")
	}
	if r.IPVersion != "" {
		switch {
		case r.Mode != "forward":
			return errors.New("STUN 穿透只支持 IPv4；IPv6 请使用端口转发")
		case r.FirewallAuto:
			return errors.New("自动配置防火墙目前只支持 IPv4 规则")
		case r.NATPMPGateway != "":
			return errors.New("NAT-PMP 只支持 IPv4 规则")
		}
	}
	if target, err := netip.ParseAddrPort(r.Target); err == nil && !r.BindOnly &&
		listen.Port() != 0 && !listen.Addr().IsUnspecified() && target == listen {
		return errors.New("转发目标不能与监听地址相同，否则会形成转发回环")
	}
	if r.BindOnly {
		// 只打洞不转发：入站流量由路由器直接转给目标，所以本地端口必须固定。
		if r.Mode != "stun" || listen.Port() == 0 {
			return errors.New("仅映射模式需要固定端口的 STUN 规则")
		}
		if r.UPnP {
			// 配合 UPnP 时由路由器转发到目标服务，目标须是局域网 IPv4 字面地址。
			target, err := netip.ParseAddrPort(r.Target)
			if err != nil || !target.Addr().Is4() || target.Port() == 0 ||
				(!target.Addr().IsPrivate() && !target.Addr().IsLinkLocalUnicast()) {
				return errors.New("仅映射模式配合 UPnP 时，转发目标须为局域网 IPv4:端口，由路由器转发到该地址")
			}
		} else if r.Target != "" && !validHostPort(r.Target) {
			return errors.New("转发目标必须是主机:端口，且端口大于 0")
		}
	} else if !validHostPort(r.Target) {
		return errors.New("转发目标必须是主机:端口，且端口大于 0")
	}
	if r.Interval < 5 || r.Interval > 300 {
		return errors.New("检测间隔需为 5 到 300 秒")
	}
	if r.MaxConnections < 0 || r.MaxConnections > MaxConnectionsLimit {
		return fmt.Errorf("最大并发连接数需为 1 到 %d，留空使用默认值 %d", MaxConnectionsLimit, DefaultMaxConnections)
	}
	if r.MaxConnections == DefaultMaxConnections {
		r.MaxConnections = 0
	}
	for i, s := range r.STUNServers {
		r.STUNServers[i] = strings.TrimSpace(s)
		if !validHostPort(r.STUNServers[i]) {
			return fmt.Errorf("无效的 STUN 服务器 %q", s)
		}
	}
	if r.KeepaliveURL != "" {
		endpoint, err := url.Parse(r.KeepaliveURL)
		if err != nil || (endpoint.Scheme != "http" && endpoint.Scheme != "https") ||
			endpoint.Hostname() == "" || endpoint.User != nil || endpoint.Fragment != "" {
			return errors.New("保活地址必须是有效的 HTTP 或 HTTPS URL")
		}
	}
	r.Script = strings.TrimSpace(strings.ReplaceAll(r.Script, "\r\n", "\n"))
	if len(r.Script) > MaxScriptBytes {
		return fmt.Errorf("脚本不能超过 %d 字节", MaxScriptBytes)
	}
	if r.Script != "" && r.Mode != "stun" {
		return errors.New("地址变化脚本仅适用于 STUN 规则")
	}
	if r.UPnPGateway != "" && !r.UPnP {
		r.UPnPGateway = ""
	}
	if r.UPnP && r.Mode != "stun" {
		return errors.New("UPnP 仅适用于 STUN 规则")
	}
	if r.UPnPGateway != "" {
		gateway, err := netip.ParseAddr(r.UPnPGateway)
		if err != nil || !gateway.Is4() || (!gateway.IsPrivate() && !gateway.IsLinkLocalUnicast()) {
			return errors.New("UPnP 网关必须是局域网 IPv4，留空自动发现")
		}
	}
	if r.NATPMPGateway != "" {
		gateway, err := netip.ParseAddr(r.NATPMPGateway)
		if err != nil || !gateway.Is4() || (!gateway.IsPrivate() && !gateway.IsLinkLocalUnicast()) {
			return errors.New("NAT-PMP 网关必须是局域网 IPv4")
		}
	}
	if (r.TLSCert == "") != (r.TLSKey == "") || (r.TLSCert != "" && (r.Protocol != "tcp" || r.BindOnly)) {
		return errors.New("TLS 证书和私钥须同时配置，且只适用于 TCP 转发")
	}
	if r.VerifyURL != "" {
		if !publish.HTTPSURL(r.VerifyURL) || r.Mode != "stun" {
			return errors.New("公网探针必须是 STUN 规则的 HTTPS URL")
		}
	}
	if r.PublicHost != "" && (r.Protocol != "tcp" || r.VerifyURL == "" || !publish.ValidHostname(r.PublicHost)) {
		return errors.New("HTTPS 验证需要 TCP 规则、外部探针及有效的域名")
	}
	return r.normalizeWebhook()
}

func (r Rule) maxConnections() int {
	if r.MaxConnections > 0 {
		return r.MaxConnections
	}
	return DefaultMaxConnections
}

func (r *Rule) normalizeWebhook() error {
	if r.WebhookGlobal {
		if r.Mode != "stun" {
			return errors.New("Webhook 仅适用于 STUN 规则")
		}
		GlobalWebhook{}.applyTo(r) // 规则自身不再保存 Webhook 配置，运行时合并全局模板
		return nil
	}
	r.WebhookURL = publish.NormalizeWebhookURL(r.WebhookURL)
	r.WebhookMethod = strings.ToUpper(strings.TrimSpace(r.WebhookMethod))
	r.WebhookTrigger = strings.ToLower(strings.TrimSpace(r.WebhookTrigger))
	if r.WebhookBearerToken != nil && *r.WebhookBearerToken == "" {
		r.WebhookBearerToken = nil
	}
	if r.WebhookHeaders != nil && len(*r.WebhookHeaders) == 0 {
		r.WebhookHeaders = nil
	}
	customSettings := r.WebhookMethod != "" || r.WebhookTrigger != "" || r.WebhookBody != "" ||
		r.WebhookBearerToken != nil || r.WebhookHeaders != nil || r.WebhookRetries != 0 ||
		r.WebhookRetrySeconds != 0 || r.WebhookSuccess != "" || r.WebhookTimeout != 0 ||
		r.WebhookRetryStrategy != "" || r.WebhookSuccessStatuses != "" || r.WebhookCheckURL != "" || r.WebhookCheckContains != ""
	if r.WebhookURL == "" {
		if customSettings {
			return errors.New("Webhook 配置需要填写 URL")
		}
		return nil
	}
	if r.Mode != "stun" {
		return errors.New("Webhook 仅适用于 STUN 规则")
	}
	if !customSettings {
		if !publish.HTTPSURL(r.WebhookURL) || r.VerifyURL == "" {
			return errors.New("Webhook 必须使用 HTTPS，并且需要配置公网探针")
		}
		if r.Protocol == "tcp" && r.PublicHost == "" {
			return errors.New("TCP Webhook 需要填写公开 HTTPS 域名")
		}
		return nil
	}
	if r.WebhookTrigger == "" {
		// 未指定时：配了公网探针就验证后发送，否则获得映射即发送（Lucky 的默认行为）。
		r.WebhookTrigger = "mapped"
		if r.VerifyURL != "" {
			r.WebhookTrigger = "verified"
		}
	}
	switch r.WebhookTrigger {
	case "verified":
		if r.VerifyURL == "" {
			return errors.New("通过公网验证后发送 Webhook 需要配置公网探针")
		}
		if r.Protocol == "tcp" && r.PublicHost == "" {
			return errors.New("通过公网验证后发送 TCP Webhook 需要填写公开 HTTPS 域名")
		}
	case "mapped":
	default:
		return errors.New("Webhook 触发条件必须为公网验证通过或获得 STUN 映射")
	}
	webhook := r.customWebhook()
	if err := webhook.Normalize(); err != nil {
		return err
	}
	r.WebhookMethod = webhook.Method
	r.WebhookBody = webhook.Body
	r.WebhookRetrySeconds = webhook.RetryIntervalSeconds
	r.WebhookTimeout = webhook.TimeoutSeconds
	r.WebhookRetryStrategy = webhook.RetryStrategy
	r.WebhookSuccessStatuses = webhook.SuccessStatuses
	r.WebhookCheckURL, r.WebhookCheckContains = webhook.CheckURL, webhook.CheckContains
	if webhook.BearerToken != "" {
		r.WebhookBearerToken = &webhook.BearerToken
	}
	if len(webhook.Headers) != 0 {
		r.WebhookHeaders = &webhook.Headers
	}
	return nil
}

func (r Rule) customWebhook() publish.Webhook {
	webhook := publish.Webhook{
		URL: r.WebhookURL, Method: r.WebhookMethod, Body: r.WebhookBody,
		Retries: r.WebhookRetries, RetryIntervalSeconds: r.WebhookRetrySeconds, SuccessContains: r.WebhookSuccess,
		TimeoutSeconds: r.WebhookTimeout, RetryStrategy: r.WebhookRetryStrategy, SuccessStatuses: r.WebhookSuccessStatuses,
		CheckURL: r.WebhookCheckURL, CheckContains: r.WebhookCheckContains,
	}
	if r.WebhookBearerToken != nil {
		webhook.BearerToken = *r.WebhookBearerToken
	}
	if r.WebhookHeaders != nil {
		webhook.Headers = *r.WebhookHeaders
	}
	return webhook
}

func (r *Rule) preserveWebhookSecrets(old Rule) {
	if strings.TrimSpace(r.WebhookMethod) == "" || publish.NormalizeWebhookURL(r.WebhookURL) != old.WebhookURL {
		return
	}
	if r.WebhookBearerToken == nil {
		r.WebhookBearerToken = old.WebhookBearerToken
	}
	if r.WebhookHeaders == nil {
		r.WebhookHeaders = old.WebhookHeaders
	}
}

// 规则的 IP 版本（ip_version）。
const (
	IPv4      = "ipv4"
	IPv6      = "ipv6"
	DualStack = "dual"
)

func validHostPort(address string) bool {
	host, port, err := net.SplitHostPort(address)
	value, portErr := strconv.ParseUint(port, 10, 16)
	return err == nil && host != "" && portErr == nil && value != 0
}

type persistedRules struct {
	Version int    `json:"version"`
	Rules   []Rule `json:"rules"`
}

func readRules(path string) ([]Rule, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var saved persistedRules
	file, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if file.Size() > maxConfigBytes {
		return nil, errors.New("规则配置文件过大")
	}
	decoder := json.NewDecoder(io.LimitReader(f, maxConfigBytes))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&saved); err != nil {
		return nil, err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, errors.New("配置文件包含额外数据")
	}
	if saved.Version != 1 || len(saved.Rules) > maxRules {
		return nil, errors.New("配置版本或规则数量无效")
	}
	ids := make(map[string]bool)
	for i := range saved.Rules {
		rule := &saved.Rules[i]
		if _, err := hex.DecodeString(rule.ID); err != nil || len(rule.ID) != 24 ||
			rule.ID != strings.ToLower(rule.ID) || ids[rule.ID] {
			return nil, errors.New("配置包含无效或重复的规则 ID")
		}
		ids[rule.ID] = true
		if err := rule.normalize(); err != nil {
			return nil, fmt.Errorf("规则 %q: %w", rule.Name, err)
		}
	}
	return saved.Rules, nil
}

func writeRules(path string, all []Rule) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".rules-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	encoder := json.NewEncoder(tmp)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(persistedRules{Version: 1, Rules: all}); err != nil {
		return err
	}
	info, err := tmp.Stat()
	if err != nil {
		return err
	}
	if info.Size() > maxConfigBytes {
		return errors.New("规则配置文件过大")
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
