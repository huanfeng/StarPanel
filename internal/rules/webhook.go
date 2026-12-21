package rules

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"starpanel/internal/publish"
)

// TestWebhook tries the supplied draft once. It does not update the saved rule,
// replace its active mapping, or consume the next automatic delivery.
func (m *Manager) TestWebhook(ctx context.Context, id string, draft Rule, endpoint netip.AddrPort) (publish.WebhookResult, error) {
	var attempt publish.WebhookResult
	draft.ID = id
	draft = m.resolved(draft)
	draft.WebhookURL = publish.NormalizeWebhookURL(draft.WebhookURL)
	draft.WebhookMethod = strings.ToUpper(strings.TrimSpace(draft.WebhookMethod))
	if id != "" {
		m.mu.Lock()
		var existing *entry
		for _, e := range m.entries {
			if e.rule().ID == id {
				existing = e
				break
			}
		}
		if existing == nil {
			m.mu.Unlock()
			return attempt, ErrNotFound
		}
		draft.preserveWebhookSecrets(existing.rule())
		if !endpoint.IsValid() {
			endpoint, _ = netip.ParseAddrPort(existing.status.Mapped)
		}
		if draft.Name == "" {
			draft.Name = existing.rule().Name
		}
		if draft.Protocol == "" {
			draft.Protocol = existing.rule().Protocol
		}
		m.mu.Unlock()
	}
	if draft.Protocol != "tcp" && draft.Protocol != "udp" {
		return attempt, errors.New("试发需要选择 TCP 或 UDP")
	}
	if draft.WebhookURL == "" {
		return attempt, errors.New("请填写 Webhook 请求地址")
	}
	legacy := draft.WebhookMethod == ""
	webhook := draft.customWebhook()
	if legacy {
		if !publish.HTTPSURL(draft.WebhookURL) {
			return attempt, errors.New("Webhook 必须使用无凭据的 HTTPS 地址")
		}
	} else if err := webhook.Normalize(); err != nil {
		return attempt, err
	}
	if !endpoint.IsValid() {
		if legacy || webhookUsesMapping(webhook) {
			return attempt, errors.New("没有可用的映射，请填写试发用的 IP 和端口")
		}
		endpoint = netip.MustParseAddrPort("192.0.2.1:443")
	} else if endpoint.Port() == 0 || endpoint.Addr().IsUnspecified() || endpoint.Addr().Zone() != "" {
		return attempt, errors.New("试发 IP 或端口无效")
	}

	now := time.Now().UTC()
	update := publish.ObservedMapping(draft.Protocol, endpoint, now)
	if legacy || !strings.EqualFold(strings.TrimSpace(draft.WebhookTrigger), "mapped") {
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(draft.PublicHost), "."))
		if host != "" && !publish.ValidHostname(host) {
			return attempt, errors.New("公开 HTTPS 域名无效")
		}
		update = publish.PreviewVerifiedMapping(draft.Protocol, endpoint, host, now)
	}
	update.RuleID, update.RuleName = id, draft.Name
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(m.ctx, cancel)
	defer stop()
	if err := m.ctx.Err(); err != nil {
		return attempt, err
	}
	method := webhook.Method
	if legacy {
		method = http.MethodPost
	}
	if id != "" {
		m.logs.append(id, "info", "webhook", "开始试发 Webhook · "+method)
	}
	var err error
	if legacy {
		attempt, err = publish.TestUpdate(ctx, draft.WebhookURL, m.opts.WebhookToken, update)
	} else {
		attempt, err = publish.TestWebhook(ctx, webhook, update)
	}
	if id != "" {
		level, message := describeWebhookAttempt(publish.WebhookAttempt{Stage: "finish", Number: 1, Total: 1, Result: attempt})
		m.logs.append(id, level, "webhook", "Webhook 试发 · "+message)
	}
	return attempt, err
}

func webhookUsesMapping(webhook publish.Webhook) bool {
	hasVariable := func(value string) bool {
		return strings.Contains(value, "#{ip}") || strings.Contains(value, "#{port}") || strings.Contains(value, "#{address}")
	}
	if hasVariable(webhook.URL) || hasVariable(webhook.Body) {
		return true
	}
	for _, value := range webhook.Headers {
		if hasVariable(value) {
			return true
		}
	}
	return false
}

func describeWebhookAttempt(attempt publish.WebhookAttempt) (level, message string) {
	count := fmt.Sprintf("第 %d/%d 次", attempt.Number, attempt.Total)
	switch attempt.Stage {
	case "start":
		return "info", "开始调用 Webhook · " + count + " · " + attempt.Result.Method
	case "retry":
		wait := time.Duration(attempt.RetryInMS) * time.Millisecond
		return "warn", fmt.Sprintf("Webhook %s失败，%s 后重试", count, wait)
	case "finish":
		details := fmt.Sprintf("%d ms", attempt.Result.ElapsedMS)
		if attempt.Result.StatusCode != 0 {
			details = fmt.Sprintf("HTTP %d · %s", attempt.Result.StatusCode, details)
		}
		if attempt.Result.OK {
			if attempt.Result.Matched != nil && *attempt.Result.Matched {
				details += " · 响应关键字匹配"
			}
			return "success", "Webhook " + count + "完成 · " + details
		}
		level := "warn"
		if attempt.Number >= attempt.Total {
			level = "error"
		}
		message := "Webhook " + count + "失败 · " + details
		if attempt.Result.Error != "" {
			message += " · " + attempt.Result.Error
		}
		return level, message
	default:
		return "info", "Webhook " + count
	}
}
