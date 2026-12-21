package publish

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	MaxWebhookRetries     = 10
	MaxWebhookRetryDelay  = 300
	MaxWebhookTimeout     = 60
	defaultWebhookTimeout = 8 * time.Second
	maxWebhookResponse    = 1 << 20
	maxWebhookRequestBody = 16 << 10
)

// Webhook describes a custom HTTPS delivery. Rule-level legacy JSON POST uses Send.
type Webhook struct {
	URL                  string
	Method               string
	Body                 string
	BearerToken          string
	Headers              map[string]string
	Retries              int
	RetryIntervalSeconds int
	RetryStrategy        string
	TimeoutSeconds       int
	SuccessStatuses      string
	SuccessContains      string
	// CheckURL/CheckContains 是可选的回读校验（见 webhook_check.go），两者都是模板。
	CheckURL      string
	CheckContains string
}

type WebhookResult struct {
	OK         bool   `json:"ok"`
	Attempted  bool   `json:"-"`
	Method     string `json:"method,omitempty"`
	StatusCode int    `json:"status_code,omitempty"`
	ElapsedMS  int64  `json:"elapsed_ms"`
	Matched    *bool  `json:"matched,omitempty"`
	Error      string `json:"error,omitempty"`
}

type WebhookAttempt struct {
	Number    int           `json:"number"`
	Total     int           `json:"total"`
	Stage     string        `json:"stage"`
	Result    WebhookResult `json:"result"`
	RetryInMS int64         `json:"retry_in_ms,omitempty"`
}

// NormalizeWebhookURL also accepts a literal escaped scheme pasted from Markdown.
func NormalizeWebhookURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if suffix, escaped := strings.CutPrefix(raw, "https\\://"); escaped {
		return "https://" + suffix
	}
	return raw
}

func (w *Webhook) Normalize() error {
	w.URL = NormalizeWebhookURL(w.URL)
	w.Method = strings.ToUpper(strings.TrimSpace(w.Method))
	switch w.Method {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodHead, http.MethodOptions:
	default:
		return errors.New("Webhook 请求方法必须为 GET、POST、PUT、PATCH、DELETE、HEAD 或 OPTIONS")
	}
	if len(w.URL) > 4096 || !WebhookURL(sampleWebhookValues.URL(w.URL)) {
		return errors.New("Webhook 地址模板必须是有效的 HTTP 或 HTTPS URL")
	}
	w.Body = normalizeWebhookBody(w.Body)
	if len(w.Body) > maxWebhookRequestBody || len(w.SuccessContains) > 1024 {
		return errors.New("Webhook 请求体或响应匹配文字过长")
	}
	if (w.Method == http.MethodGet || w.Method == http.MethodHead) && w.Body != "" {
		return errors.New("GET 和 HEAD Webhook 不支持请求体")
	}
	if w.Method == http.MethodHead && w.SuccessContains != "" {
		return errors.New("HEAD Webhook 不支持匹配响应内容")
	}
	if w.Retries < 0 || w.Retries > MaxWebhookRetries || w.RetryIntervalSeconds < 0 ||
		w.RetryIntervalSeconds > MaxWebhookRetryDelay {
		return errors.New("Webhook 重试次数需为 0 到 10，间隔需为 0 到 300 秒")
	}
	if w.Retries > 0 && w.RetryIntervalSeconds == 0 {
		w.RetryIntervalSeconds = 5
	}
	w.RetryStrategy = strings.ToLower(strings.TrimSpace(w.RetryStrategy))
	if w.RetryStrategy == "" {
		w.RetryStrategy = "fixed"
	}
	if w.RetryStrategy != "fixed" && w.RetryStrategy != "exponential" {
		return errors.New("Webhook 重试策略必须为固定间隔或指数退避")
	}
	if w.TimeoutSeconds < 0 || w.TimeoutSeconds > MaxWebhookTimeout {
		return errors.New("Webhook 超时需为 0 到 60 秒")
	}
	w.SuccessStatuses = strings.TrimSpace(w.SuccessStatuses)
	if _, err := parseWebhookStatuses(w.SuccessStatuses); err != nil {
		return err
	}
	if err := w.normalizeCheck(); err != nil {
		return err
	}
	if len(w.BearerToken) > 2048 || !validHeaderValue(w.BearerToken) || strings.ContainsAny(w.BearerToken, " \t") {
		return errors.New("Webhook Bearer Token 无效")
	}
	if len(w.Headers) > 12 {
		return errors.New("Webhook 最多支持 12 个自定义请求头")
	}
	headers := make(map[string]string, len(w.Headers))
	for name, value := range w.Headers {
		if !validHeaderName(name) || len(value) > 1024 || !validHeaderValue(value) {
			return errors.New("Webhook 请求头名称或值无效")
		}
		name = http.CanonicalHeaderKey(name)
		switch name {
		case "Host", "Content-Length", "Connection", "Proxy-Connection", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade":
			return errors.New("Webhook 请求头包含保留名称")
		case "Authorization":
			if w.BearerToken != "" {
				return errors.New("Webhook Bearer Token 与自定义 Authorization 请求头只能配置一项")
			}
		}
		if _, duplicate := headers[name]; duplicate {
			return errors.New("Webhook 请求头名称重复")
		}
		headers[name] = value
	}
	if len(headers) != 0 {
		w.Headers = headers
	} else {
		w.Headers = nil
	}
	return nil
}

func validHeaderValue(value string) bool {
	for _, b := range []byte(value) {
		if b < ' ' && b != '\t' || b == 127 {
			return false
		}
	}
	return true
}

func validHeaderName(name string) bool {
	if name == "" || len(name) > 128 {
		return false
	}
	for _, c := range name {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			strings.ContainsRune("!#$%&'*+-.^\x60_|~", c) {
			continue
		}
		return false
	}
	return true
}

const webhookStatusLimit = 600

func parseWebhookStatuses(raw string) ([webhookStatusLimit]bool, error) {
	var allowed [webhookStatusLimit]bool
	if raw == "" {
		raw = "2xx"
	}
	invalid := errors.New("Webhook 成功状态码须为 100–599 或 1xx–5xx，以逗号分隔")
	if len(raw) > 128 {
		return allowed, invalid
	}
	for _, entry := range strings.Split(strings.ReplaceAll(raw, "，", ","), ",") {
		code := strings.ToLower(strings.TrimSpace(entry))
		if len(code) == 3 && code[0] >= '1' && code[0] <= '5' && code[1:] == "xx" {
			start := int(code[0]-'0') * 100
			for i := start; i < start+100; i++ {
				allowed[i] = true
			}
			continue
		}
		n, err := strconv.Atoi(code)
		if err != nil || len(code) != 3 || n < 100 || n >= len(allowed) {
			return allowed, invalid
		}
		allowed[n] = true
	}
	return allowed, nil
}

func SendWebhook(ctx context.Context, webhook Webhook, update Update) error {
	_, err := DeliverWebhook(ctx, webhook, update, nil)
	return err
}

func sendWebhook(ctx context.Context, webhook Webhook, update Update, transport http.RoundTripper) error {
	_, err := deliverWebhook(ctx, webhook, update, nil, transport, false)
	return err
}

// DeliverWebhook sends a configured request and reports each explicit attempt.
// Events and results carry request timing and status, never request data.
func DeliverWebhook(ctx context.Context, webhook Webhook, update Update, observe func(WebhookAttempt)) (WebhookResult, error) {
	return deliverWebhook(ctx, webhook, update, observe, nil, false)
}

// TestWebhook sends one real request using the same template and success checks
// as automatic delivery, without running its configured retries.
func TestWebhook(ctx context.Context, webhook Webhook, update Update) (WebhookResult, error) {
	return deliverWebhook(ctx, webhook, update, nil, nil, true)
}

// DeliverUpdate sends a single legacy JSON event without template expansion.
func DeliverUpdate(ctx context.Context, endpoint, token string, update Update, observe func(WebhookAttempt)) (WebhookResult, error) {
	result := WebhookResult{Method: http.MethodPost}
	if !HTTPSURL(endpoint) {
		return failWebhook(result, errors.New("Webhook 地址必须是有效的 HTTPS URL"))
	}
	body, err := json.Marshal(update)
	if err != nil {
		return failWebhook(result, errors.New("无法生成 Webhook JSON 事件"))
	}
	statuses, _ := parseWebhookStatuses("")
	return runWebhook(ctx, Webhook{Method: http.MethodPost, BearerToken: token}, endpoint, string(body), statuses, observe, nil)
}

func TestUpdate(ctx context.Context, endpoint, token string, update Update) (WebhookResult, error) {
	return DeliverUpdate(ctx, endpoint, token, update, nil)
}

func deliverWebhook(ctx context.Context, webhook Webhook, update Update, observe func(WebhookAttempt), transport http.RoundTripper, singleAttempt bool) (WebhookResult, error) {
	if err := webhook.Normalize(); err != nil {
		return failWebhook(WebhookResult{}, err)
	}
	if singleAttempt {
		webhook.Retries = 0
	}
	result := WebhookResult{Method: webhook.Method}
	address, err := netip.ParseAddr(update.Address)
	if err != nil || address.Zone() != "" || (update.Port == 0 && update.Domain == "") {
		return failWebhook(result, errors.New("Webhook 没有有效的映射地址或端口"))
	}
	values := webhookValues{endpoint: netip.AddrPortFrom(address, update.Port), update: update}
	endpoint := values.URL(webhook.URL)
	if len(endpoint) > 4096 || !WebhookURL(endpoint) {
		return failWebhook(result, errors.New("替换变量后 Webhook 地址无效或过长"))
	}
	body := values.body(webhook.Body)
	if len(body) > maxWebhookRequestBody {
		return failWebhook(result, errors.New("替换变量后 Webhook 请求体过长"))
	}
	for name, value := range webhook.Headers {
		value = values.text(value)
		if len(value) > 1024 || !validHeaderValue(value) {
			return failWebhook(result, errors.New("替换变量后 Webhook 请求头值无效或过长"))
		}
		webhook.Headers[name] = value
	}
	statuses, _ := parseWebhookStatuses(webhook.SuccessStatuses)
	return runWebhook(ctx, webhook, endpoint, body, statuses, observe, transport)
}

func runWebhook(ctx context.Context, webhook Webhook, endpoint, body string, statuses [webhookStatusLimit]bool, observe func(WebhookAttempt), transport http.RoundTripper) (WebhookResult, error) {
	timeout := defaultWebhookTimeout
	if webhook.TimeoutSeconds != 0 {
		timeout = time.Duration(webhook.TimeoutSeconds) * time.Second
	}
	if transport == nil {
		transport = http.DefaultTransport
		if defaultTransport, ok := transport.(*http.Transport); ok {
			// Avoid the automatic replay that can follow a pooled
			// connection failure.
			fresh := defaultTransport.Clone()
			fresh.DisableKeepAlives = true
			transport = fresh
		}
	}
	client := &http.Client{
		Transport:     transport,
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	total := webhook.Retries + 1
	result := WebhookResult{Method: webhook.Method}
	for number := 1; ; number++ {
		if err := ctx.Err(); err != nil {
			return failWebhook(result, err)
		}
		attempt := WebhookAttempt{Number: number, Total: total, Stage: "start", Result: result}
		if observe != nil {
			observe(attempt)
		}
		var err error
		result, err = webhookRequest(ctx, client, webhook, endpoint, body, statuses)
		attempt.Stage, attempt.Result = "finish", result
		if observe != nil {
			observe(attempt)
		}
		if err == nil {
			return result, nil
		}
		if ctx.Err() != nil {
			return failWebhook(result, ctx.Err())
		}
		if number == total {
			if number == 1 {
				return result, err
			}
			return result, fmt.Errorf("共尝试 %d 次：%w", number, err)
		}
		delay := webhook.retryDelay(number)
		attempt.Stage, attempt.RetryInMS = "retry", delay.Milliseconds()
		if observe != nil {
			observe(attempt)
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return failWebhook(result, ctx.Err())
		case <-timer.C:
		}
		result = WebhookResult{Method: webhook.Method}
	}
}

func (w Webhook) retryDelay(attempt int) time.Duration {
	delay := w.RetryIntervalSeconds
	if w.RetryStrategy == "exponential" {
		delay = min(delay<<(attempt-1), MaxWebhookRetryDelay)
	}
	return time.Duration(delay) * time.Second
}

func failWebhook(result WebhookResult, err error) (WebhookResult, error) {
	result.OK = false
	result.Error = err.Error()
	return result, err
}

func webhookRequest(ctx context.Context, client *http.Client, webhook Webhook, endpoint, body string, statuses [webhookStatusLimit]bool) (result WebhookResult, failure error) {
	result.Method = webhook.Method
	started := time.Now()
	defer func() {
		result.ElapsedMS = time.Since(started).Milliseconds()
	}()
	req, err := http.NewRequestWithContext(ctx, webhook.Method, endpoint, strings.NewReader(body))
	if err != nil {
		return failWebhook(result, errors.New("无法创建 Webhook 请求"))
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for name, value := range webhook.Headers {
		req.Header.Set(name, value)
	}
	if webhook.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+webhook.BearerToken)
	}
	result.Attempted = true
	res, err := client.Do(req)
	if err != nil {
		return failWebhook(result, safeWebhookTransportError(ctx, err))
	}
	defer res.Body.Close()
	result.StatusCode = res.StatusCode
	if res.StatusCode < 0 || res.StatusCode >= len(statuses) || !statuses[res.StatusCode] {
		return failWebhook(result, fmt.Errorf("服务器返回 HTTP %d，未满足成功状态码", res.StatusCode))
	}
	if webhook.SuccessContains != "" {
		data, err := io.ReadAll(io.LimitReader(res.Body, maxWebhookResponse))
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return failWebhook(result, safeWebhookTransportError(ctx, err))
			}
			return failWebhook(result, errors.New("读取 Webhook 响应失败"))
		}
		matched := bytes.Contains(data, []byte(webhook.SuccessContains))
		result.Matched = &matched
		if !matched {
			return failWebhook(result, errors.New("Webhook 响应未包含成功文字"))
		}
	}
	result.OK = true
	return result, nil
}

func safeWebhookTransportError(ctx context.Context, err error) error {
	// Underlying errors can contain the complete request URL or response data.
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var networkError net.Error
	var dnsError *net.DNSError
	var certError *tls.CertificateVerificationError
	var unknownCA x509.UnknownAuthorityError
	var hostnameError x509.HostnameError
	var invalidCert x509.CertificateInvalidError
	switch {
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &networkError) && networkError.Timeout():
		return errors.New("Webhook 请求超时")
	case errors.As(err, &dnsError):
		return errors.New("无法解析 Webhook 域名")
	case errors.As(err, &certError) || errors.As(err, &unknownCA) || errors.As(err, &hostnameError) || errors.As(err, &invalidCert):
		return errors.New("Webhook TLS 证书验证失败")
	case errors.Is(err, syscall.ECONNREFUSED):
		return errors.New("Webhook 服务器拒绝连接")
	default:
		return errors.New("Webhook HTTPS 请求失败")
	}
}
