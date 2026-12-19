package ddns

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

const maxAccounts = 16

// providerNames 是需要账号的服务商及其显示名称；以后支持其它服务商时在这里登记。
var providerNames = map[string]string{
	"cloudflare": "Cloudflare",
}

// Account 是 DNS 服务商账号：凭据只保存一份，多个任务按 ID 引用。
type Account struct {
	ID       string  `json:"id"`
	Name     string  `json:"name"`
	Provider string  `json:"provider"`
	APIToken *string `json:"api_token,omitempty"`
}

// PublicAccount 是对外展示的账号，不含凭据。
type PublicAccount struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Provider    string `json:"provider"`
	APITokenSet bool   `json:"api_token_set"`
	// Tasks 为引用该账号的任务数；被引用的账号不能删除。
	Tasks int `json:"tasks"`
}

// AccountCheck 是验证账号凭据的结果。
type AccountCheck struct {
	// Zones 为该 Token 可访问的域名（Cloudflare Zone），最多列出 50 个。
	Zones []string `json:"zones"`
}

func newID() string {
	var id [12]byte
	_, _ = rand.Read(id[:])
	return hex.EncodeToString(id[:])
}

func (a Account) clone() Account {
	if a.APIToken != nil {
		v := *a.APIToken
		a.APIToken = &v
	}
	return a
}

func (a Account) token() string {
	if a.APIToken == nil {
		return ""
	}
	return *a.APIToken
}

func (a *Account) normalize() error {
	a.Name = strings.TrimSpace(a.Name)
	a.Provider = strings.ToLower(strings.TrimSpace(a.Provider))
	if a.Name == "" || len(a.Name) > 64 {
		return errors.New("账号名称不能为空或超过 64 字节")
	}
	if _, ok := providerNames[a.Provider]; !ok {
		return errors.New("账号类型无效，目前支持 Cloudflare")
	}
	if a.APIToken != nil {
		token := strings.TrimSpace(*a.APIToken)
		a.APIToken = &token
	}
	if a.APIToken == nil || *a.APIToken == "" {
		return errors.New("请填写 API Token")
	}
	if len(*a.APIToken) > 512 || !printableToken(*a.APIToken) {
		return errors.New("API Token 无效")
	}
	return nil
}

// checkTaskAccount 确认任务引用的账号存在且类型与服务商一致。
func checkTaskAccount(task Task, accounts []Account) error {
	if task.Account == "" {
		return nil
	}
	i := slices.IndexFunc(accounts, func(a Account) bool { return a.ID == task.Account })
	if i < 0 {
		return errors.New("所选账号不存在，请重新选择")
	}
	if accounts[i].Provider != task.Provider {
		return fmt.Errorf("账号「%s」不是 %s 账号", accounts[i].Name, providerNames[task.Provider])
	}
	return nil
}

func (m *Manager) Accounts() []PublicAccount {
	m.mu.Lock()
	defer m.mu.Unlock()
	result := make([]PublicAccount, 0, len(m.accounts))
	for _, a := range m.accounts {
		used := 0
		for _, e := range m.entries {
			if e.task.Account == a.ID {
				used++
			}
		}
		result = append(result, PublicAccount{ID: a.ID, Name: a.Name, Provider: a.Provider, APITokenSet: a.APIToken != nil, Tasks: used})
	}
	return result
}

func (m *Manager) CreateAccount(a Account) (PublicAccount, error) {
	a.ID = newID()
	return m.saveAccount(a.ID, &a, true)
}

// UpdateAccount 更新账号；APIToken 为空时保留原 Token。Token 变化时重启引用它的任务。
func (m *Manager) UpdateAccount(id string, a Account) (PublicAccount, error) {
	a.ID = id
	return m.saveAccount(id, &a, false)
}

// DeleteAccount 删除未被任何任务引用的账号。
func (m *Manager) DeleteAccount(id string) error {
	_, err := m.saveAccount(id, nil, false)
	return err
}

func (m *Manager) saveAccount(id string, proposed *Account, create bool) (PublicAccount, error) {
	m.ops.Lock()
	defer m.ops.Unlock()
	if m.ctx.Err() != nil {
		return PublicAccount{}, errors.New("DDNS 服务正在停止")
	}
	index := slices.IndexFunc(m.accounts, func(a Account) bool { return a.ID == id })
	if !create && index < 0 {
		return PublicAccount{}, ErrAccountNotFound
	}
	if create && index >= 0 {
		return PublicAccount{}, errors.New("账号 ID 已存在，请重试")
	}
	users := 0
	for _, e := range m.entries {
		if e.task.Account == id {
			users++
		}
	}
	accounts := slices.Clone(m.accounts)
	switch {
	case proposed == nil:
		if users > 0 {
			return PublicAccount{}, fmt.Errorf("还有 %d 个任务在使用该账号，请先修改这些任务", users)
		}
		accounts = slices.Delete(accounts, index, index+1)
	default:
		next := proposed.clone()
		if !create {
			old := m.accounts[index]
			if next.APIToken == nil || strings.TrimSpace(*next.APIToken) == "" {
				next.APIToken = old.clone().APIToken
			}
			if users > 0 && strings.ToLower(strings.TrimSpace(next.Provider)) != old.Provider {
				return PublicAccount{}, errors.New("账号正在被任务使用，不能修改类型")
			}
		}
		if err := next.normalize(); err != nil {
			return PublicAccount{}, err
		}
		if create {
			if len(accounts) >= maxAccounts {
				return PublicAccount{}, fmt.Errorf("最多添加 %d 个账号", maxAccounts)
			}
			accounts = append(accounts, next)
		} else {
			accounts[index] = next
		}
		proposed = &next
	}
	if err := writeConfig(m.opts.Path, accounts, m.tasks()); err != nil {
		return PublicAccount{}, fmt.Errorf("保存账号失败: %w", err)
	}
	changed := !create && proposed != nil && m.accounts[index].token() != proposed.token()
	m.mu.Lock()
	m.accounts = accounts
	m.mu.Unlock()
	if changed {
		// Token 变化：用新凭据重启引用该账号的任务。
		for i, e := range m.entries {
			if e.task.Account != id {
				continue
			}
			e.cancel()
			<-e.done
			m.logs.append(e.task.ID, "info", "lifecycle", "账号凭据已更新，任务重新启动", e.task.secrets())
			next := m.start(e.task)
			m.mu.Lock()
			m.entries[i] = next
			m.mu.Unlock()
		}
	}
	if proposed == nil {
		return PublicAccount{}, nil
	}
	return PublicAccount{ID: proposed.ID, Name: proposed.Name, Provider: proposed.Provider, APITokenSet: true, Tasks: users}, nil
}

// CheckAccount 用账号凭据调用服务商接口，返回可访问的域名，用来确认 Token 有效且有权限。
func (m *Manager) CheckAccount(ctx context.Context, id string) (AccountCheck, error) {
	m.mu.Lock()
	i := slices.IndexFunc(m.accounts, func(a Account) bool { return a.ID == id })
	var account Account
	if i >= 0 {
		account = m.accounts[i].clone()
	}
	m.mu.Unlock()
	if i < 0 {
		return AccountCheck{}, ErrAccountNotFound
	}
	client := newCloudflareClient(m.opts.CloudflareBase, m.opts.HTTPClient, account.token(), CloudflareConfig{})
	var zones []struct {
		Name string `json:"name"`
	}
	if err := client.call(ctx, http.MethodGet, "/zones", url.Values{"per_page": {"50"}}, nil, &zones); err != nil {
		return AccountCheck{}, err
	}
	result := AccountCheck{Zones: make([]string, 0, len(zones))}
	for _, z := range zones {
		result.Zones = append(result.Zones, z.Name)
	}
	if len(result.Zones) == 0 {
		return result, errors.New("Token 有效，但没有可访问的域名，请检查 Token 的 Zone 权限范围")
	}
	return result, nil
}

// accountToken 返回账号的凭据（用于建立客户端与日志脱敏）。调用方须持有 m.mu 或 m.ops。
func (m *Manager) accountToken(id string) string {
	for _, a := range m.accounts {
		if a.ID == id {
			return a.token()
		}
	}
	return ""
}

// tasks 返回当前全部任务配置。调用方须持有 m.ops。
func (m *Manager) tasks() []Task {
	result := make([]Task, 0, len(m.entries))
	for _, e := range m.entries {
		result = append(result, e.task)
	}
	return result
}
