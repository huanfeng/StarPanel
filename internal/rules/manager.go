package rules

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"starpanel/internal/publish"
	"starpanel/internal/traffic"
)

var ErrNotFound = errors.New("规则不存在")

type Options struct {
	Path           string
	VerifyKey      string
	WebhookToken   string
	Admin          netip.AddrPort
	ReservedTCP    netip.AddrPort
	DefaultServers func(protocol string) []string
	// AdminFunc 可选：管理地址可能在运行中改变时返回当前值，优先于 Admin。
	AdminFunc func() netip.AddrPort
}

type View struct {
	Rule    PublicRule       `json:"rule"`
	Status  Status           `json:"status"`
	Traffic traffic.Snapshot `json:"traffic"`
}

type PublicRule struct {
	Rule
	WebhookBearerTokenSet bool     `json:"webhook_bearer_token_set,omitempty"`
	WebhookHeaderNames    []string `json:"webhook_header_names,omitempty"`
}

type Status struct {
	Phase     string `json:"phase"`
	Local     string `json:"local,omitempty"`
	Mapped    string `json:"mapped,omitempty"`
	Network   string `json:"network,omitempty"`
	Keepalive string `json:"keepalive,omitempty"`
	Observer  string `json:"observer,omitempty"`
	Gateway   string `json:"gateway,omitempty"`
	UPnP      string `json:"upnp,omitempty"`
	// UPnPState：confirmed（路由器回读确认）、unconfirmed（路由器不支持回读，只能以添加成功为准）、failed。
	UPnPState string `json:"upnp_state,omitempty"`
	// UPnPExternal 是路由器报告的外网地址；UPnPDoubleNAT 表示它本身是内网/运营商 NAT 地址。
	UPnPExternal  string `json:"upnp_external,omitempty"`
	UPnPDoubleNAT bool   `json:"upnp_double_nat,omitempty"`
	Verification  string `json:"verification,omitempty"`
	HTTPSURL      string `json:"https_url,omitempty"`
	Webhook       string `json:"webhook,omitempty"`
	// 以下是 Webhook 投递的结构化状态，映射变化时**不清空**：界面据此判断外部是否已拿到当前地址。
	// WebhookState：sending（发送或重试中）、ok（最近一次成功）、failed（最近一次失败）。
	WebhookState string `json:"webhook_state,omitempty"`
	// WebhookSent 是最近一次成功送达的地址（host:port）及时间。
	WebhookSent   string    `json:"webhook_sent,omitempty"`
	WebhookSentAt time.Time `json:"webhook_sent_at,omitzero"`
	// WebhookChecked 是回读校验确认接收方已生效的地址及时间（配置了回读地址时才有）。
	WebhookChecked   string    `json:"webhook_checked,omitempty"`
	WebhookCheckedAt time.Time `json:"webhook_checked_at,omitzero"`
	// WebhookError 是最近一次失败的原因及时间；之后成功也保留，便于排查偶发失败。
	WebhookError   string    `json:"webhook_error,omitempty"`
	WebhookErrorAt time.Time `json:"webhook_error_at,omitzero"`
	Error          string    `json:"error,omitempty"`
	CheckedAt      time.Time `json:"checked_at,omitzero"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type entry struct {
	// traffic 统计该规则自本次启动（或最近一次保存）以来的转发流量与连接数。
	traffic *traffic.Counters
	// cfg 是规则当前配置。只改 Webhook、名称、脚本等不影响监听和映射的字段时原地替换（热更新），
	// 运行中的 goroutine 随时可能读取，所以用原子指针；读取一律经 rule()。
	cfg    atomic.Pointer[Rule]
	status Status
	cancel context.CancelFunc
	done   chan struct{}
	check  chan struct{}
	script scriptState
	// republish 由热更新设置：下一次检测时放弃当前映射的投递进度，按新的 Webhook 配置重新发送。
	republish atomic.Bool
}

func (e *entry) rule() Rule { return *e.cfg.Load() }

type binding struct {
	protocol string
	endpoint netip.AddrPort
}

type Manager struct {
	ctx            context.Context
	cancel         context.CancelFunc
	opts           Options
	ops            sync.Mutex
	mu             sync.Mutex
	entries        []*entry
	bindings       map[binding]bool
	logs           *ruleLogs
	global         GlobalWebhook
	verifyEndpoint func(context.Context, Rule, string, netip.AddrPort) (publish.Update, error)
	sendUpdate     func(context.Context, string, string, publish.Update) error
	sendWebhook    func(context.Context, publish.Webhook, publish.Update) error
	checkWebhook   func(context.Context, publish.Webhook, publish.Update) (publish.CheckResult, error)
	interfaces     func() []Interface
	defaultAddr    func() (netip.Addr, error)
}

func Open(parent context.Context, opts Options) (*Manager, error) {
	saved, err := readRules(opts.Path)
	if err != nil {
		return nil, err
	}
	global, err := readGlobalWebhook(opts.Path + ".webhook.json")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	m := &Manager{global: global,
		ctx: ctx, cancel: cancel, opts: opts, bindings: make(map[binding]bool), logs: openRuleLogs(opts.Path, saved),
		verifyEndpoint: verifyEndpoint, interfaces: Interfaces, defaultAddr: DefaultIPv4,
	}
	for _, rule := range saved {
		m.entries = append(m.entries, m.start(rule))
	}
	return m, nil
}

func (m *Manager) Close() {
	m.ops.Lock()
	defer m.ops.Unlock()
	m.cancel()
	for _, e := range m.entries {
		<-e.done
	}
}

func (m *Manager) List() []View {
	m.mu.Lock()
	defer m.mu.Unlock()
	result := make([]View, 0, len(m.entries))
	for _, e := range m.entries {
		result = append(result, snapshot(e))
	}
	return result
}

func snapshot(e *entry) View {
	rule := e.rule()
	public := PublicRule{Rule: rule, WebhookBearerTokenSet: rule.WebhookBearerToken != nil}
	if rule.WebhookHeaders != nil {
		for name := range *rule.WebhookHeaders {
			public.WebhookHeaderNames = append(public.WebhookHeaderNames, name)
		}
		slices.Sort(public.WebhookHeaderNames)
	}
	view := View{public, e.status, e.traffic.Snapshot()}
	view.Rule.STUNServers = append([]string{}, rule.STUNServers...)
	return view
}

func (m *Manager) Create(rule Rule) (View, error) {
	var id [12]byte
	rand.Read(id[:])
	rule.ID = hex.EncodeToString(id[:])
	return m.save(rule.ID, &rule, true)
}

func (m *Manager) Update(id string, rule Rule) (View, error) {
	rule.ID = id
	return m.save(id, &rule, false)
}

func (m *Manager) Delete(id string) error {
	_, err := m.save(id, nil, false)
	return err
}

func (m *Manager) SetEnabled(id string, enabled bool) (View, error) {
	m.ops.Lock()
	defer m.ops.Unlock()
	for _, e := range m.entries {
		if e.rule().ID == id {
			if e.rule().Enabled == enabled {
				m.mu.Lock()
				defer m.mu.Unlock()
				return snapshot(e), nil
			}
			rule := e.rule()
			rule.Enabled = enabled
			return m.saveLocked(id, &rule, false)
		}
	}
	return View{}, ErrNotFound
}

func (m *Manager) save(id string, proposed *Rule, create bool) (View, error) {
	m.ops.Lock()
	defer m.ops.Unlock()
	return m.saveLocked(id, proposed, create)
}

func (m *Manager) saveLocked(id string, proposed *Rule, create bool) (View, error) {
	if m.ctx.Err() != nil {
		return View{}, errors.New("规则服务正在停止")
	}
	if proposed != nil {
		if !create {
			for _, e := range m.entries {
				if e.rule().ID == id {
					proposed.preserveWebhookSecrets(e.rule())
					break
				}
			}
		}
		proposed.STUNServers = append([]string(nil), proposed.STUNServers...)
		if err := proposed.normalize(); err != nil {
			return View{}, err
		}
		if proposed.WebhookGlobal {
			m.mu.Lock()
			global := m.global
			m.mu.Unlock()
			if err := proposed.checkGlobalUse(global); err != nil {
				return View{}, err
			}
		}
	}
	index := -1
	desired := make([]Rule, 0, len(m.entries)+1)
	for i, existing := range m.entries {
		if existing.rule().ID == id {
			if create {
				return View{}, errors.New("规则 ID 已存在，请重试")
			}
			index = i
			if proposed != nil {
				desired = append(desired, *proposed)
			}
			continue
		}
		if proposed != nil && proposed.Enabled && existing.rule().Enabled && rulesConflict(*proposed, existing.rule()) {
			return View{}, fmt.Errorf("规则 %q 已使用此监听端口", existing.rule().Name)
		}
		desired = append(desired, existing.rule())
	}
	if create {
		if len(m.entries) == maxRules {
			return View{}, fmt.Errorf("最多管理 %d 条规则", maxRules)
		}
		desired = append(desired, *proposed)
	} else if index == -1 {
		return View{}, ErrNotFound
	}
	if err := writeRules(m.opts.Path, desired); err != nil {
		return View{}, fmt.Errorf("保存规则失败: %w", err)
	}
	if index >= 0 && proposed != nil {
		if old := m.entries[index]; hotSwappable(old.rule(), *proposed) {
			m.applyHot(old, *proposed)
			m.mu.Lock()
			defer m.mu.Unlock()
			return snapshot(old), nil
		}
	}
	if index >= 0 {
		old := m.entries[index]
		old.cancel()
		<-old.done
	}
	var next *entry
	if proposed != nil {
		event := "规则配置已更新"
		if create {
			m.logs.add(id)
			event = "规则已创建"
		} else if m.entries[index].rule().Enabled != proposed.Enabled {
			event = "规则已停用"
			if proposed.Enabled {
				event = "规则已启用"
			}
		}
		m.logs.append(id, "info", "lifecycle", event)
		next = m.start(*proposed)
	} else {
		m.logs.remove(id)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case create:
		m.entries = append(m.entries, next)
	case next == nil:
		m.entries = append(m.entries[:index], m.entries[index+1:]...)
	default:
		m.entries[index] = next
	}
	if next != nil {
		return snapshot(next), nil
	}
	return View{}, nil
}

// runtimeShape 去掉不影响监听、映射和转发的字段（名称、脚本、Webhook）。
// 两份配置的 runtimeShape 相同时，保存只需原地替换配置，不必重建监听：
// 重建会换一个本地端口，STUN 映射随之改变，外部要等新地址送达才能恢复访问。
func runtimeShape(r Rule) Rule {
	r.Name, r.Script, r.WebhookGlobal = "", "", false
	GlobalWebhook{}.applyTo(&r)
	return r
}

func hotSwappable(before, after Rule) bool {
	return reflect.DeepEqual(runtimeShape(before), runtimeShape(after))
}

// applyHot 原地替换规则配置。Webhook（含名称，它是模板变量）有变化时按新配置重新发送当前映射；
// 脚本有变化时对当前映射执行一次新脚本。两者都通过一次按需检测触发，不会重建监听。
func (m *Manager) applyHot(e *entry, next Rule) {
	before := e.rule()
	e.cfg.Store(&next)
	m.logs.append(next.ID, "info", "lifecycle", "规则配置已更新（只涉及名称、Webhook 或脚本，监听与映射保持不变）")
	if !next.Enabled {
		return
	}
	webhookChanged := before.Name != next.Name || before.WebhookGlobal != next.WebhookGlobal || !reflect.DeepEqual(globalFromRule(before), globalFromRule(next))
	if webhookChanged {
		e.republish.Store(true)
	}
	if before.Script != next.Script {
		e.script.reset()
	}
	if webhookChanged || before.Script != next.Script {
		select {
		case e.check <- struct{}{}:
		default:
		}
	}
}

func rulesConflict(a, b Rule) bool {
	x := netip.MustParseAddrPort(a.Listen)
	y := netip.MustParseAddrPort(b.Listen)
	return a.Protocol == b.Protocol && x.Port() != 0 && x.Port() == y.Port() &&
		((a.Interface == "" && b.Interface == "" &&
			(x.Addr() == y.Addr() || x.Addr().IsUnspecified() || y.Addr().IsUnspecified())) ||
			(a.Interface != "" && a.Interface == b.Interface &&
				(x.Addr() == y.Addr() || x.Addr().IsUnspecified() || y.Addr().IsUnspecified())))
}

func (m *Manager) Check(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.entries {
		if e.rule().ID == id {
			if !e.rule().Enabled {
				return errors.New("请先启用规则")
			}
			select {
			case e.check <- struct{}{}:
			default:
			}
			m.record(m.ctx, e, "info", "probe", "收到手动检测请求")
			return nil
		}
	}
	return ErrNotFound
}

func (m *Manager) RefreshDefaultServers(protocol string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.entries {
		rule := e.rule()
		if rule.Enabled && rule.Mode == "stun" && rule.Protocol == protocol && len(rule.STUNServers) == 0 {
			select {
			case e.check <- struct{}{}:
			default:
			}
		}
	}
}

func (m *Manager) start(rule Rule) *entry {
	ctx, cancel := context.WithCancel(m.ctx)
	e := &entry{cancel: cancel, done: make(chan struct{}), check: make(chan struct{}, 1), traffic: new(traffic.Counters)}
	e.cfg.Store(&rule)
	e.status = Status{Phase: "disabled", UpdatedAt: time.Now().UTC()}
	if rule.Enabled {
		e.status.Phase = "starting"
		m.record(ctx, e, "info", "lifecycle", "规则运行已启动")
		go func() {
			defer close(e.done)
			m.run(ctx, e)
		}()
	} else {
		close(e.done)
	}
	return e
}

func (m *Manager) update(ctx context.Context, e *entry, change func(*Status)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ctx.Err() == nil {
		change(&e.status)
		e.status.UpdatedAt = time.Now().UTC()
	}
}

type Interface struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses"`
}

// DefaultIPv4 返回默认路由出口的本机 IPv4：UDP 只做路由选择，不发送任何数据包。
func DefaultIPv4() (netip.Addr, error) {
	conn, err := net.Dial("udp4", "223.5.5.5:53")
	if err != nil {
		return netip.Addr{}, err
	}
	defer conn.Close()
	local, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return netip.Addr{}, errors.New("无法确定默认出口地址")
	}
	addr, ok := netip.AddrFromSlice(local.IP)
	if !ok || !addr.Unmap().Is4() || addr.Unmap().IsUnspecified() {
		return netip.Addr{}, errors.New("无法确定默认出口地址")
	}
	return addr.Unmap(), nil
}

func Interfaces() []Interface {
	result := make([]Interface, 0)
	all, _ := net.Interfaces()
	for _, iface := range all {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		item := Interface{Name: iface.Name}
		for _, addr := range addrs {
			// IPv4 全部列出；IPv6 只列可对外的全局地址（链路本地地址需要带网卡区域，不能直接监听）。
			prefix, err := netip.ParsePrefix(addr.String())
			if err == nil && (prefix.Addr().Is4() || prefix.Addr().IsGlobalUnicast()) {
				item.Addresses = append(item.Addresses, prefix.Addr().String())
			}
		}
		if len(item.Addresses) != 0 {
			result = append(result, item)
		}
	}
	return result
}
