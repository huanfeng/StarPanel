package ddns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

const defaultCloudflareBase = "https://api.cloudflare.com/client/v4"

// 记录同步结果。
const (
	resultCreated   = "created"
	resultUpdated   = "updated"
	resultUnchanged = "unchanged"
)

type cloudflareClient struct {
	base    string
	token   string
	zoneID  string
	ttl     int
	proxied bool
	http    *http.Client

	mu    sync.Mutex
	zones map[string]string
}

func newCloudflareClient(base string, client *http.Client, cfg CloudflareConfig) *cloudflareClient {
	if base == "" {
		base = defaultCloudflareBase
	}
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	token := ""
	if cfg.APIToken != nil {
		token = *cfg.APIToken
	}
	return &cloudflareClient{
		base: strings.TrimRight(base, "/"), token: token, zoneID: cfg.ZoneID, ttl: cfg.TTL,
		proxied: cfg.Proxied, http: client, zones: make(map[string]string),
	}
}

type cfEnvelope struct {
	Success bool `json:"success"`
	Errors  []struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
	Result json.RawMessage `json:"result"`
}

type cfRecord struct {
	ID      string  `json:"id"`
	Type    string  `json:"type"`
	Name    string  `json:"name"`
	Content string  `json:"content"`
	TTL     int     `json:"ttl"`
	Proxied bool    `json:"proxied"`
	Data    *cfData `json:"data,omitempty"`
}

// cfData 是 SRV 记录的结构化内容。
type cfData struct {
	Priority int    `json:"priority"`
	Weight   int    `json:"weight"`
	Port     int    `json:"port"`
	Target   string `json:"target"`
}

// call 发送一次请求并解析 Cloudflare 的统一响应；任何错误都不含 Token。
func (c *cloudflareClient) call(ctx context.Context, method, path string, query url.Values, body any, out any) error {
	endpoint := c.base + path
	if len(query) != 0 {
		endpoint += "?" + query.Encode()
	}
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return errors.New("无法生成 Cloudflare 请求")
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return errors.New("无法创建 Cloudflare 请求")
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("Cloudflare 请求失败（网络错误）")
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return errors.New("读取 Cloudflare 响应失败")
	}
	var env cfEnvelope
	decodeErr := json.Unmarshal(data, &env)
	if res.StatusCode < 200 || res.StatusCode > 299 || decodeErr != nil || !env.Success {
		return c.apiError(res.StatusCode, env, decodeErr)
	}
	if out != nil {
		if err := json.Unmarshal(env.Result, out); err != nil {
			return errors.New("无法解析 Cloudflare 响应")
		}
	}
	return nil
}

func (c *cloudflareClient) apiError(status int, env cfEnvelope, decodeErr error) error {
	message := fmt.Sprintf("Cloudflare 返回 HTTP %d", status)
	if decodeErr == nil && len(env.Errors) != 0 {
		parts := make([]string, 0, len(env.Errors))
		for _, e := range env.Errors {
			parts = append(parts, fmt.Sprintf("%d: %s", e.Code, e.Message))
		}
		message += "（" + strings.Join(parts, "; ") + "）"
	}
	return errors.New(redact(message, []string{c.token}))
}

// findZone 逐级去掉域名前缀，查找管理该域名的 zone。
func (c *cloudflareClient) findZone(ctx context.Context, domain string) (string, error) {
	if c.zoneID != "" {
		return c.zoneID, nil
	}
	name := strings.TrimPrefix(domain, "*.")
	c.mu.Lock()
	cached := c.zones[name]
	c.mu.Unlock()
	if cached != "" {
		return cached, nil
	}
	labels := strings.Split(name, ".")
	for i := 0; i+2 <= len(labels); i++ {
		candidate := strings.Join(labels[i:], ".")
		var zones []struct {
			ID string `json:"id"`
		}
		query := url.Values{"name": {candidate}, "per_page": {"1"}}
		if err := c.call(ctx, http.MethodGet, "/zones", query, nil, &zones); err != nil {
			return "", fmt.Errorf("查询 Zone 失败: %w", err)
		}
		if len(zones) != 0 && zones[0].ID != "" {
			c.mu.Lock()
			c.zones[name] = zones[0].ID
			c.mu.Unlock()
			return zones[0].ID, nil
		}
	}
	return "", fmt.Errorf("未找到管理 %s 的 Cloudflare Zone，请检查 Token 权限或手动填写 Zone ID", domain)
}

// Sync 确保 domain 的 A/AAAA 记录指向 ip：不存在则创建，内容一致则跳过，否则 PATCH 更新。
func (c *cloudflareClient) Sync(ctx context.Context, domain string, ip netip.Addr) (string, error) {
	recordType := "A"
	if ip.Is6() {
		recordType = "AAAA"
	}
	zone, err := c.findZone(ctx, domain)
	if err != nil {
		return "", err
	}
	var existing []cfRecord
	query := url.Values{"type": {recordType}, "name": {domain}}
	if err := c.call(ctx, http.MethodGet, "/zones/"+zone+"/dns_records", query, nil, &existing); err != nil {
		c.forgetZone(domain)
		return "", fmt.Errorf("查询 DNS 记录失败: %w", err)
	}
	desired := map[string]any{"type": recordType, "name": domain, "content": ip.String(), "ttl": c.ttl, "proxied": c.proxied}
	if len(existing) == 0 {
		if err := c.call(ctx, http.MethodPost, "/zones/"+zone+"/dns_records", nil, desired, nil); err != nil {
			return "", fmt.Errorf("创建 DNS 记录失败: %w", err)
		}
		return resultCreated, nil
	}
	record := existing[0]
	sameTTL := c.proxied || record.TTL == c.ttl
	if sameAddress(record.Content, ip) && sameTTL && record.Proxied == c.proxied {
		return resultUnchanged, nil
	}
	patch := map[string]any{"content": ip.String(), "ttl": c.ttl, "proxied": c.proxied}
	if err := c.call(ctx, http.MethodPatch, "/zones/"+zone+"/dns_records/"+record.ID, nil, patch, nil); err != nil {
		return "", fmt.Errorf("更新 DNS 记录失败: %w", err)
	}
	return resultUpdated, nil
}

// SyncSRV 确保 SRV 记录 name 指向 target:port（优先级 0、权重 0）。SRV 记录不支持代理。
func (c *cloudflareClient) SyncSRV(ctx context.Context, name, target string, port uint16) (string, error) {
	zone, err := c.findZone(ctx, name)
	if err != nil {
		return "", err
	}
	var existing []cfRecord
	query := url.Values{"type": {"SRV"}, "name": {name}}
	if err := c.call(ctx, http.MethodGet, "/zones/"+zone+"/dns_records", query, nil, &existing); err != nil {
		c.forgetZone(name)
		return "", fmt.Errorf("查询 SRV 记录失败: %w", err)
	}
	data := cfData{Port: int(port), Target: target}
	desired := map[string]any{"type": "SRV", "name": name, "ttl": c.ttl, "data": data}
	if len(existing) == 0 {
		if err := c.call(ctx, http.MethodPost, "/zones/"+zone+"/dns_records", nil, desired, nil); err != nil {
			return "", fmt.Errorf("创建 SRV 记录失败: %w", err)
		}
		return resultCreated, nil
	}
	record := existing[0]
	if record.Data != nil && *record.Data == data && record.TTL == c.ttl {
		return resultUnchanged, nil
	}
	if err := c.call(ctx, http.MethodPatch, "/zones/"+zone+"/dns_records/"+record.ID, nil,
		map[string]any{"ttl": c.ttl, "data": data}, nil); err != nil {
		return "", fmt.Errorf("更新 SRV 记录失败: %w", err)
	}
	return resultUpdated, nil
}

func (c *cloudflareClient) forgetZone(domain string) {
	if c.zoneID != "" {
		return
	}
	c.mu.Lock()
	delete(c.zones, strings.TrimPrefix(domain, "*."))
	c.mu.Unlock()
}

func sameAddress(content string, ip netip.Addr) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(content))
	return err == nil && addr.Unmap() == ip.Unmap()
}
