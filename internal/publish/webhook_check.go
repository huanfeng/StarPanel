package publish

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"
)

// 回读校验：Webhook 返回成功只说明接收方收下了请求，不代表它对外提供的内容已经更新
// （接收方并发写入互相覆盖、最终一致的存储、缓存都会让它返回旧地址）。配置回读地址后，
// 投递成功再读取这个地址，确认里面已经是期望的内容。
//
// 回读用 GET、不跟随跳转、不携带 Webhook 的令牌和请求头（回读地址通常是公开的跳转或查询地址，
// 不应把凭据发给它）。被检查的文本是跳转的 Location 加上响应正文，所以 302 跳转与纯文本输出都能校验。

const (
	maxCheckResponse = 64 << 10
	maxCheckSnippet  = 160
	checkTimeout     = 8 * time.Second
)

// CheckResult 是一次回读的结果。Observed 是截断后的响应摘要，便于日志里看出接收方实际返回了什么。
type CheckResult struct {
	OK         bool   `json:"ok"`
	StatusCode int    `json:"status_code,omitempty"`
	Expected   string `json:"expected,omitempty"`
	Observed   string `json:"observed,omitempty"`
	ElapsedMS  int64  `json:"elapsed_ms"`
	Error      string `json:"error,omitempty"`
}

// normalizeCheck 校验回读配置；没有配置回读地址时期望内容必须为空。
func (w *Webhook) normalizeCheck() error {
	w.CheckURL = NormalizeWebhookURL(w.CheckURL)
	w.CheckContains = strings.TrimSpace(w.CheckContains)
	if w.CheckURL == "" {
		if w.CheckContains != "" {
			return errors.New("填写回读期望内容时需要同时填写回读地址")
		}
		return nil
	}
	if len(w.CheckURL) > 4096 || !WebhookURL(sampleWebhookValues.URL(w.CheckURL)) {
		return errors.New("回读地址模板必须是有效的 HTTP 或 HTTPS URL")
	}
	if w.CheckContains == "" {
		return errors.New("回读校验需要填写期望内容，例如 :#{port} 或 #{address}")
	}
	if len(w.CheckContains) > 1024 {
		return errors.New("回读期望内容过长")
	}
	if !strings.Contains(w.CheckContains, "#{") {
		return errors.New("回读期望内容应包含 #{port}、#{ip} 或 #{address} 等变量，否则无法判断是否为当前地址")
	}
	return nil
}

// CheckWebhook 读取回读地址一次，判断接收方是否已对外提供 update 对应的内容。
func CheckWebhook(ctx context.Context, webhook Webhook, update Update) (CheckResult, error) {
	return checkWebhook(ctx, webhook, update, nil)
}

func checkWebhook(ctx context.Context, webhook Webhook, update Update, transport http.RoundTripper) (result CheckResult, failure error) {
	fail := func(err error) (CheckResult, error) {
		result.OK, result.Error = false, err.Error()
		return result, err
	}
	if err := webhook.normalizeCheck(); err != nil {
		return fail(err)
	}
	if webhook.CheckURL == "" {
		return fail(errors.New("未配置回读地址"))
	}
	address, err := netip.ParseAddr(update.Address)
	if err != nil || address.Zone() != "" || (update.Port == 0 && update.Domain == "") {
		return fail(errors.New("回读校验没有有效的映射地址或端口"))
	}
	values := webhookValues{endpoint: netip.AddrPortFrom(address, update.Port), update: update}
	endpoint := values.URL(webhook.CheckURL)
	if len(endpoint) > 4096 || !WebhookURL(endpoint) {
		return fail(errors.New("替换变量后回读地址无效或过长"))
	}
	result.Expected = values.text(webhook.CheckContains)
	if transport == nil {
		transport = http.DefaultTransport
		if defaultTransport, ok := transport.(*http.Transport); ok {
			fresh := defaultTransport.Clone()
			fresh.DisableKeepAlives = true
			transport = fresh
		}
	}
	client := &http.Client{
		Transport:     transport,
		Timeout:       checkTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	started := time.Now()
	defer func() { result.ElapsedMS = time.Since(started).Milliseconds() }()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fail(errors.New("无法创建回读请求"))
	}
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Pragma", "no-cache")
	res, err := client.Do(req)
	if err != nil {
		return fail(fmt.Errorf("回读请求失败：%w", safeWebhookTransportError(ctx, err)))
	}
	defer res.Body.Close()
	result.StatusCode = res.StatusCode
	data, err := io.ReadAll(io.LimitReader(res.Body, maxCheckResponse))
	if err != nil {
		return fail(errors.New("读取回读响应失败"))
	}
	var text strings.Builder
	if location := res.Header.Get("Location"); location != "" {
		text.WriteString(location)
		text.WriteString("\n")
	}
	text.Write(data)
	observed := text.String()
	result.Observed = snippet(observed)
	if res.StatusCode >= 400 {
		return fail(fmt.Errorf("回读地址返回 HTTP %d", res.StatusCode))
	}
	if !strings.Contains(observed, result.Expected) {
		return fail(fmt.Errorf("接收方仍未生效：期望包含 %s，实际为 %s", result.Expected, quoteSnippet(result.Observed)))
	}
	result.OK = true
	return result, nil
}

func snippet(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= maxCheckSnippet {
		return s
	}
	cut := maxCheckSnippet
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

func quoteSnippet(s string) string {
	if s == "" {
		return "（空）"
	}
	return "「" + s + "」"
}
