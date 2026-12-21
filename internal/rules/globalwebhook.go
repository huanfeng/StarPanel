package rules

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
)

// GlobalWebhook 是所有勾选「使用全局 Webhook」的 STUN 规则共用的自定义 Webhook 模板。
// JSON 字段名与 Rule 中的 webhook_* 字段一致，前端可复用同一套表单。
// 这是内网管理后台的功能，令牌和请求头随配置一起返回，方便核对和维护。
type GlobalWebhook struct {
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
	WebhookCheckURL        string             `json:"webhook_check_url,omitempty"`
	WebhookCheckContains   string             `json:"webhook_check_contains,omitempty"`
}

// GlobalWebhookView 是返回给管理界面的形式（含令牌和请求头）。
type GlobalWebhookView struct {
	GlobalWebhook
	WebhookBearerTokenSet bool     `json:"webhook_bearer_token_set,omitempty"`
	WebhookHeaderNames    []string `json:"webhook_header_names,omitempty"`
}

func globalFromRule(r Rule) GlobalWebhook {
	return GlobalWebhook{
		WebhookURL: r.WebhookURL, WebhookMethod: r.WebhookMethod, WebhookTrigger: r.WebhookTrigger,
		WebhookBody: r.WebhookBody, WebhookBearerToken: r.WebhookBearerToken, WebhookHeaders: r.WebhookHeaders,
		WebhookRetries: r.WebhookRetries, WebhookRetrySeconds: r.WebhookRetrySeconds,
		WebhookTimeout: r.WebhookTimeout, WebhookRetryStrategy: r.WebhookRetryStrategy,
		WebhookSuccessStatuses: r.WebhookSuccessStatuses, WebhookSuccess: r.WebhookSuccess,
		WebhookCheckURL: r.WebhookCheckURL, WebhookCheckContains: r.WebhookCheckContains,
	}
}

func (g GlobalWebhook) applyTo(r *Rule) {
	r.WebhookURL, r.WebhookMethod, r.WebhookTrigger, r.WebhookBody = g.WebhookURL, g.WebhookMethod, g.WebhookTrigger, g.WebhookBody
	r.WebhookBearerToken, r.WebhookHeaders = g.WebhookBearerToken, g.WebhookHeaders
	r.WebhookRetries, r.WebhookRetrySeconds, r.WebhookTimeout = g.WebhookRetries, g.WebhookRetrySeconds, g.WebhookTimeout
	r.WebhookRetryStrategy, r.WebhookSuccessStatuses, r.WebhookSuccess = g.WebhookRetryStrategy, g.WebhookSuccessStatuses, g.WebhookSuccess
	r.WebhookCheckURL, r.WebhookCheckContains = g.WebhookCheckURL, g.WebhookCheckContains
}

// resolved 返回规则实际生效的配置：使用全局 Webhook 的规则在此合并全局模板，
// 其余规则原样返回。合并只发生在运行期，不会写回规则文件。
func (m *Manager) resolved(rule Rule) Rule {
	if !rule.WebhookGlobal {
		return rule
	}
	m.mu.Lock()
	global := m.global
	m.mu.Unlock()
	global.applyTo(&rule)
	return rule
}

func (m *Manager) globalPath() string { return m.opts.Path + ".webhook.json" }

// GlobalWebhook 返回当前全局 Webhook。
func (m *Manager) GlobalWebhook() GlobalWebhookView {
	m.mu.Lock()
	defer m.mu.Unlock()
	return globalView(m.global)
}

func globalView(g GlobalWebhook) GlobalWebhookView {
	view := GlobalWebhookView{GlobalWebhook: g, WebhookBearerTokenSet: g.WebhookBearerToken != nil}
	if g.WebhookHeaders != nil {
		for name := range *g.WebhookHeaders {
			view.WebhookHeaderNames = append(view.WebhookHeaderNames, name)
		}
		slices.Sort(view.WebhookHeaderNames)
	}
	return view
}

// checkGlobalUse 校验使用全局 Webhook 的规则：把全局模板套到规则上，
// 走与规则内 Webhook 完全相同的校验（触发条件需要的公网探针、TCP 域名等）。
func (r Rule) checkGlobalUse(global GlobalWebhook) error {
	if global.WebhookURL == "" {
		return errors.New("尚未设置全局 Webhook，请先在任一规则的 Webhook 页保存为全局")
	}
	global.applyTo(&r)
	r.WebhookGlobal = false
	return r.normalizeWebhook()
}

// SetGlobalWebhook 校验并保存全局 Webhook，使用它的规则按新配置重新发送当前映射（不重启）。
// 请求中未提供的令牌和请求头沿用已保存的值；URL 为空表示清除全局 Webhook。
func (m *Manager) SetGlobalWebhook(next GlobalWebhook) (GlobalWebhookView, error) {
	m.ops.Lock()
	defer m.ops.Unlock()
	if m.ctx.Err() != nil {
		return GlobalWebhookView{}, errors.New("规则服务正在停止")
	}
	m.mu.Lock()
	old := m.global
	m.mu.Unlock()
	if next.WebhookURL != "" && old.WebhookURL != "" && next.WebhookURL == old.WebhookURL {
		if next.WebhookBearerToken == nil {
			next.WebhookBearerToken = old.WebhookBearerToken
		}
		if next.WebhookHeaders == nil {
			next.WebhookHeaders = old.WebhookHeaders
		}
	}
	if next.WebhookURL == "" {
		next = GlobalWebhook{}
	} else {
		// 以 UDP 规则 + 占位探针做模板自身的校验；各规则的触发条件要求在保存规则时再检查。
		probe := Rule{Mode: "stun", Protocol: "udp", VerifyURL: "https://probe.invalid"}
		next.applyTo(&probe)
		if probe.WebhookMethod == "" {
			probe.WebhookMethod = "POST"
		}
		if err := probe.normalizeWebhook(); err != nil {
			return GlobalWebhookView{}, err
		}
		next = globalFromRule(probe)
	}
	if err := writeGlobalWebhook(m.globalPath(), next); err != nil {
		return GlobalWebhookView{}, fmt.Errorf("保存全局 Webhook 失败: %w", err)
	}
	m.mu.Lock()
	m.global = next
	m.mu.Unlock()
	// 规则在运行时读取全局模板（resolved），不需要重启：只让使用它的规则按新配置重新发送当前映射，
	// 避免重建监听导致映射改变。
	for _, e := range m.entries {
		rule := e.rule()
		if !rule.WebhookGlobal {
			continue
		}
		m.logs.append(rule.ID, "info", "lifecycle", "全局 Webhook 已更新，将按新配置重新发送（监听与映射保持不变）")
		if !rule.Enabled {
			continue
		}
		e.republish.Store(true)
		select {
		case e.check <- struct{}{}:
		default:
		}
	}
	return globalView(next), nil
}

func readGlobalWebhook(path string) (GlobalWebhook, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return GlobalWebhook{}, nil
	}
	if err != nil {
		return GlobalWebhook{}, err
	}
	defer f.Close()
	var g GlobalWebhook
	decoder := json.NewDecoder(io.LimitReader(f, 256<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&g); err != nil {
		return GlobalWebhook{}, fmt.Errorf("读取全局 Webhook: %w", err)
	}
	return g, nil
}

func writeGlobalWebhook(path string, g GlobalWebhook) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".webhook-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if err := json.NewEncoder(tmp).Encode(g); err != nil {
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
