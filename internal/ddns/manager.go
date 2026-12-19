// Package ddns 按任务周期性检测公网 IP，并在变化时通过 Cloudflare 或 Webhook 更新 DNS 记录。
package ddns

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"easypanel/internal/publish"
)

var (
	ErrNotFound        = errors.New("任务不存在")
	ErrAccountNotFound = errors.New("账号不存在")
)

type Options struct {
	Path string
	// Rules 返回 STUN 规则当前的公网映射；为 nil 时规则来源不可用。
	Rules func() []RuleEndpoint
	// Interfaces 返回本机网卡；为 nil 时使用 SystemInterfaces。
	Interfaces func() []NetInterface

	// 以下字段供测试注入，生产环境留空即可。
	// HTTPClient 非空时用于 IP 查询与 Cloudflare 请求（此时不再按协议族拨号）。
	HTTPClient *http.Client
	// CloudflareBase 为 Cloudflare API 根地址，默认 https://api.cloudflare.com/client/v4。
	CloudflareBase string
	Now            func() time.Time
	// After 返回 d 之后触发的通道，默认基于 time.NewTimer。
	After func(d time.Duration) <-chan time.Time
}

type View struct {
	Task   PublicTask `json:"task"`
	Status Status     `json:"status"`
}

// RecordStatus 描述一条 (域名, 记录类型) 最近一次同步的结果。
type RecordStatus struct {
	Domain    string    `json:"domain"`
	Type      string    `json:"type"` // A 或 AAAA
	IP        string    `json:"ip,omitempty"`
	Result    string    `json:"result"` // created / updated / unchanged / error
	Error     string    `json:"error,omitempty"`
	UpdatedAt time.Time `json:"updated_at,omitzero"`
}

type Status struct {
	// Phase: disabled / starting / checking / ok / error
	Phase string `json:"phase"`
	// IPv4、IPv6 为最近一次检测到的公网地址。
	IPv4 string `json:"ipv4,omitempty"`
	IPv6 string `json:"ipv6,omitempty"`
	// LastResult: updated / unchanged / partial / error
	LastResult string    `json:"last_result,omitempty"`
	Error      string    `json:"error,omitempty"`
	CheckedAt  time.Time `json:"checked_at,omitzero"`
	// UpdatedAt 为最近一次成功写入 DNS（创建、更新或 Webhook 送达）的时间。
	UpdatedAt time.Time      `json:"updated_at,omitzero"`
	Records   []RecordStatus `json:"records"`
}

type entry struct {
	task Task
	// token 为启动时所用账号的凭据；secrets 为日志与错误中要脱敏的全部密文。
	token   string
	secrets []string
	status  Status
	cancel  context.CancelFunc
	done    chan struct{}
	check   chan struct{}
}

type Manager struct {
	ctx    context.Context
	cancel context.CancelFunc
	opts   Options
	ops    sync.Mutex
	mu     sync.Mutex

	entries  []*entry
	accounts []Account
	logs     *taskLogs
	resolver sourceResolver
	now      func() time.Time

	sendWebhook func(context.Context, publish.Webhook, publish.Update, func(publish.WebhookAttempt)) (publish.WebhookResult, error)
}

func Open(parent context.Context, opts Options) (*Manager, error) {
	accounts, saved, migrated, err := readConfig(opts.Path)
	if err != nil {
		return nil, err
	}
	if migrated {
		// v1 把 Token 存在任务里：写回 v2，Token 移到账号中。
		if err := writeConfig(opts.Path, accounts, saved); err != nil {
			return nil, fmt.Errorf("迁移 DDNS 配置失败: %w", err)
		}
	}
	ctx, cancel := context.WithCancel(parent)
	m := &Manager{ctx: ctx, cancel: cancel, opts: opts, now: opts.Now, accounts: accounts, sendWebhook: publish.DeliverWebhook}
	if m.now == nil {
		m.now = time.Now
	}
	m.resolver = sourceResolver{rules: opts.Rules, interfaces: m.listInterfaces, fetch: newHTTPFetcher(opts.HTTPClient)}
	m.logs = openTaskLogs(opts.Path, saved, m.now)
	for _, task := range saved {
		m.entries = append(m.entries, m.start(task))
	}
	return m, nil
}

func (m *Manager) listInterfaces() []NetInterface {
	if m.opts.Interfaces != nil {
		return m.opts.Interfaces()
	}
	return SystemInterfaces()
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
	status := e.status
	status.Records = slices.Clone(status.Records)
	if status.Records == nil {
		status.Records = []RecordStatus{}
	}
	return View{Task: e.task.public(), Status: status}
}

func (m *Manager) Create(task Task) (View, error) {
	task.ID = newID()
	return m.save(task.ID, &task, true)
}

func (m *Manager) Update(id string, task Task) (View, error) {
	task.ID = id
	return m.save(id, &task, false)
}

func (m *Manager) Delete(id string) error {
	_, err := m.save(id, nil, false)
	return err
}

func (m *Manager) SetEnabled(id string, enabled bool) (View, error) {
	m.ops.Lock()
	defer m.ops.Unlock()
	for _, e := range m.entries {
		if e.task.ID == id {
			if e.task.Enabled == enabled {
				m.mu.Lock()
				defer m.mu.Unlock()
				return snapshot(e), nil
			}
			task := e.task.clone()
			task.Enabled = enabled
			return m.saveLocked(id, &task, false)
		}
	}
	return View{}, ErrNotFound
}

// RunNow 立即触发一次检测；与周期检测不同，它会忽略“IP 未变化”的缓存并强制同步一次。
func (m *Manager) RunNow(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.entries {
		if e.task.ID == id {
			if !e.task.Enabled {
				return errors.New("请先启用任务")
			}
			select {
			case e.check <- struct{}{}:
			default:
			}
			m.record(m.ctx, e, "info", "check", "收到手动检测请求")
			return nil
		}
	}
	return ErrNotFound
}

func (m *Manager) Logs(id string) ([]Event, error) {
	return m.logs.list(id)
}

func (m *Manager) save(id string, proposed *Task, create bool) (View, error) {
	m.ops.Lock()
	defer m.ops.Unlock()
	return m.saveLocked(id, proposed, create)
}

func (m *Manager) saveLocked(id string, proposed *Task, create bool) (View, error) {
	if m.ctx.Err() != nil {
		return View{}, errors.New("DDNS 服务正在停止")
	}
	if proposed != nil {
		*proposed = proposed.clone()
		if !create {
			i := slices.IndexFunc(m.entries, func(e *entry) bool { return e.task.ID == id })
			if i < 0 {
				return View{}, ErrNotFound
			}
			proposed.preserveSecrets(m.entries[i].task)
		}
		if err := proposed.normalize(m.listInterfaces(), true); err != nil {
			return View{}, err
		}
		if err := checkTaskAccount(*proposed, m.accounts); err != nil {
			return View{}, err
		}
	}
	index := -1
	desired := make([]Task, 0, len(m.entries)+1)
	for i, existing := range m.entries {
		if existing.task.ID == id {
			if create {
				return View{}, errors.New("任务 ID 已存在，请重试")
			}
			index = i
			if proposed != nil {
				desired = append(desired, *proposed)
			}
			continue
		}
		if proposed != nil && tasksConflict(*proposed, existing.task) {
			return View{}, fmt.Errorf("任务 %q 已在管理相同的 Cloudflare 域名记录", existing.task.Name)
		}
		desired = append(desired, existing.task)
	}
	if create {
		if len(m.entries) >= maxTasks {
			return View{}, fmt.Errorf("最多管理 %d 个任务", maxTasks)
		}
		desired = append(desired, *proposed)
	} else if index == -1 {
		return View{}, ErrNotFound
	}
	if err := writeConfig(m.opts.Path, m.accounts, desired); err != nil {
		return View{}, fmt.Errorf("保存任务失败: %w", err)
	}
	if index >= 0 {
		old := m.entries[index]
		old.cancel()
		<-old.done
	}
	var next *entry
	if proposed != nil {
		event := "任务配置已更新"
		if create {
			m.logs.add(id)
			event = "任务已创建"
		} else if m.entries[index].task.Enabled != proposed.Enabled {
			event = "任务已停用"
			if proposed.Enabled {
				event = "任务已启用"
			}
		}
		m.logs.append(id, "info", "lifecycle", event, proposed.secrets())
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

// tasksConflict 判断两个启用的 Cloudflare 任务是否会争抢同一条记录。
func tasksConflict(a, b Task) bool {
	if !a.Enabled || !b.Enabled || a.Provider != "cloudflare" || b.Provider != "cloudflare" {
		return false
	}
	if a.IPVersion != "both" && b.IPVersion != "both" && a.IPVersion != b.IPVersion {
		return false
	}
	return slices.ContainsFunc(a.Domains, func(d string) bool { return slices.Contains(b.Domains, d) })
}

func (m *Manager) start(task Task) *entry {
	ctx, cancel := context.WithCancel(m.ctx)
	e := &entry{task: task, cancel: cancel, done: make(chan struct{}), check: make(chan struct{}, 1)}
	e.token = m.accountToken(task.Account)
	e.secrets = task.secrets()
	if e.token != "" {
		e.secrets = append(e.secrets, e.token)
	}
	e.status = Status{Phase: "disabled", Records: []RecordStatus{}}
	if task.Enabled {
		e.status.Phase = "starting"
		m.record(ctx, e, "info", "lifecycle", "任务运行已启动")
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
	}
}

func (m *Manager) record(ctx context.Context, e *entry, level, kind, message string) {
	if ctx.Err() == nil {
		m.logs.append(e.task.ID, level, kind, message, e.secrets)
	}
}

// backoff 返回连续第 fails 次失败后的等待时间：10s 起指数增长，上限为检测间隔。
func backoff(fails, interval int) time.Duration {
	limit := time.Duration(interval) * time.Second
	delay := 10 * time.Second
	for i := 1; i < fails && delay < limit; i++ {
		delay *= 2
	}
	return min(delay, limit)
}

func (m *Manager) run(ctx context.Context, e *entry) {
	r := &runner{m: m, e: e, task: e.task, applied: make(map[string]string), records: make(map[string]RecordStatus), failing: make(map[string]bool)}
	switch e.task.Provider {
	case "cloudflare":
		r.provider = newCloudflareClient(m.opts.CloudflareBase, m.opts.HTTPClient, e.token, e.task.Cloudflare)
	default:
		r.provider = &webhookProvider{m: m, task: e.task}
	}
	force := false
	fails := 0
	for {
		ok := r.cycle(ctx, force)
		if ctx.Err() != nil {
			return
		}
		delay := time.Duration(e.task.Interval) * time.Second
		if ok {
			fails = 0
		} else {
			fails++
			delay = backoff(fails, e.task.Interval)
		}
		var wait <-chan time.Time
		stop := func() {}
		if m.opts.After != nil {
			wait = m.opts.After(delay)
		} else {
			timer := time.NewTimer(delay)
			wait, stop = timer.C, func() { timer.Stop() }
		}
		select {
		case <-ctx.Done():
			stop()
			return
		case <-e.check:
			force = true
		case <-wait:
			force = false
		}
		stop()
	}
}

// recordProvider 把 (域名, IP) 写入 DNS 服务商。
type recordProvider interface {
	Sync(ctx context.Context, domain string, ip netip.Addr) (string, error)
}

type runner struct {
	m        *Manager
	e        *entry
	task     Task
	provider recordProvider
	applied  map[string]string       // "域名|类型" -> 上次成功写入的 IP
	records  map[string]RecordStatus // 同上，用于状态展示
	failing  map[string]bool         // 正处于失败状态的 IP 查询地址，只在状态变化时记日志
}

func recordType(ip netip.Addr) string {
	if ip.Is6() {
		return "AAAA"
	}
	return "A"
}

func (r *runner) versions() []string {
	if r.task.IPVersion == "both" {
		return []string{"ipv4", "ipv6"}
	}
	return []string{r.task.IPVersion}
}

// cycle 执行一次“检测 IP → 与上次成功值比较 → 必要时更新”，返回是否全部成功。
func (r *runner) cycle(ctx context.Context, force bool) bool {
	m, e := r.m, r.e
	m.update(ctx, e, func(s *Status) { s.Phase = "checking" })
	var failures []string
	synced, cached, failed := 0, 0, 0
	for _, version := range r.versions() {
		res, err := m.resolver.resolve(ctx, r.task.Source, version)
		if ctx.Err() == nil {
			r.noteSources(ctx, version, res)
		}
		ip := res.Addr
		if err != nil {
			if ctx.Err() != nil {
				return false
			}
			message := fmt.Sprintf("获取 %s 失败: %v", familyName(version), err)
			failures = append(failures, message)
			failed++
			m.record(ctx, e, "error", "error", message)
			continue
		}
		r.observe(ctx, version, ip)
		var port uint16
		if version == "ipv4" {
			port = m.resolver.port(r.task.Source)
		}
		// 已写入值：Webhook 会把端口一并发出（#{port}），端口变化也要重发；A/AAAA 记录只看 IP。
		applied := ip.String()
		if hook, ok := r.provider.(*webhookProvider); ok {
			hook.port = port
			if port != 0 {
				applied = netip.AddrPortFrom(ip, port).String()
			}
		}
		for _, domain := range r.task.Domains {
			key := domain + "|" + recordType(ip)
			if !force && r.applied[key] == applied {
				cached++
				continue
			}
			result, err := r.provider.Sync(ctx, domain, ip)
			now := m.now().UTC()
			if err != nil {
				if ctx.Err() != nil {
					return false
				}
				message := redact(fmt.Sprintf("%s %s 更新失败: %v", domain, recordType(ip), err), r.e.secrets)
				failures = append(failures, message)
				failed++
				m.record(ctx, e, "error", "error", message)
				rec := r.records[key]
				rec.Domain, rec.Type, rec.Result, rec.Error = domain, recordType(ip), "error", message
				if rec.IP == "" {
					rec.IP = ip.String()
				}
				r.records[key] = rec
				continue
			}
			r.applied[key] = applied
			r.records[key] = RecordStatus{Domain: domain, Type: recordType(ip), IP: ip.String(), Result: result, UpdatedAt: now}
			if result == resultUnchanged {
				cached++
				m.record(ctx, e, "info", "unchanged", fmt.Sprintf("%s %s 已是 %s，无需更新", domain, recordType(ip), ip))
				continue
			}
			synced++
			verb := "已更新"
			if result == resultCreated {
				verb = "已创建"
			}
			m.record(ctx, e, "success", "updated", fmt.Sprintf("%s %s %s → %s", domain, recordType(ip), verb, ip))
		}
		s, c, f, failure := r.syncSRV(ctx, force, port)
		synced, cached, failed = synced+s, cached+c, failed+f
		failures = append(failures, failure...)
	}
	now := m.now().UTC()
	if synced == 0 && failed == 0 && cached > 0 {
		m.record(ctx, e, "info", "unchanged", "IP 未变化，无需更新")
	}
	result := "unchanged"
	switch {
	case failed > 0 && synced+cached == 0:
		result = "error"
	case failed > 0:
		result = "partial"
	case synced > 0:
		result = "updated"
	}
	m.update(ctx, e, func(s *Status) {
		s.CheckedAt = now
		s.LastResult = result
		s.Error = strings.Join(failures, "；")
		s.Phase = "ok"
		if failed > 0 {
			s.Phase = "error"
		}
		if synced > 0 {
			s.UpdatedAt = now
		}
		s.Records = r.recordList()
	})
	return failed == 0
}

// syncSRV 把 STUN 映射端口写入 SRV 记录，目标为任务的第一个域名。
func (r *runner) syncSRV(ctx context.Context, force bool, port uint16) (synced, cached, failed int, failures []string) {
	cf, ok := r.provider.(*cloudflareClient)
	if !ok || port == 0 || len(r.task.Cloudflare.SRVNames) == 0 {
		return
	}
	m, e := r.m, r.e
	target := r.task.Domains[0]
	value := fmt.Sprintf("%s:%d", target, port)
	for _, name := range r.task.Cloudflare.SRVNames {
		key := name + "|SRV"
		if !force && r.applied[key] == value {
			cached++
			continue
		}
		result, err := cf.SyncSRV(ctx, name, target, port)
		now := m.now().UTC()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			message := redact(fmt.Sprintf("%s SRV 更新失败: %v", name, err), r.e.secrets)
			failures = append(failures, message)
			failed++
			m.record(ctx, e, "error", "error", message)
			r.records[key] = RecordStatus{Domain: name, Type: "SRV", IP: value, Result: "error", Error: message}
			continue
		}
		r.applied[key] = value
		r.records[key] = RecordStatus{Domain: name, Type: "SRV", IP: value, Result: result, UpdatedAt: now}
		if result == resultUnchanged {
			cached++
			continue
		}
		synced++
		m.record(ctx, e, "success", "updated", fmt.Sprintf("%s SRV → %s", name, value))
	}
	return
}

// noteSources 记录 HTTP 查询地址的失败与恢复。外部服务随时可能失效或改格式，
// 只要后面的地址成功就不影响更新，因此记为警告；同一地址持续失败只记第一次。
func (r *runner) noteSources(ctx context.Context, version string, res resolution) {
	for _, f := range res.Failures {
		key := version + "|" + f.URL
		if r.failing[key] {
			continue
		}
		r.failing[key] = true
		next := "，已改用下一个地址"
		if res.Used == "" {
			next = ""
		}
		r.m.record(ctx, r.e, "warn", "source", fmt.Sprintf("%s 查询地址 %s 失败: %v%s", familyName(version), f.URL, f.Err, next))
	}
	if key := version + "|" + res.Used; res.Used != "" && r.failing[key] {
		delete(r.failing, key)
		r.m.record(ctx, r.e, "info", "source", fmt.Sprintf("%s 查询地址 %s 已恢复", familyName(version), res.Used))
	}
}

// observe 记录检测到的 IP，变化时写入 ip_changed 事件。
func (r *runner) observe(ctx context.Context, version string, ip netip.Addr) {
	var previous string
	r.m.update(ctx, r.e, func(s *Status) {
		field := &s.IPv4
		if version == "ipv6" {
			field = &s.IPv6
		}
		previous, *field = *field, ip.String()
	})
	if previous != ip.String() {
		message := fmt.Sprintf("检测到 %s 地址 %s", familyName(version), ip)
		if previous != "" {
			message = fmt.Sprintf("%s 地址变化 %s → %s", familyName(version), previous, ip)
		}
		r.m.record(ctx, r.e, "info", "ip_changed", message)
	}
}

func (r *runner) recordList() []RecordStatus {
	list := make([]RecordStatus, 0, len(r.records))
	for _, domain := range r.task.Domains {
		for _, typ := range []string{"A", "AAAA"} {
			if rec, ok := r.records[domain+"|"+typ]; ok {
				list = append(list, rec)
			}
		}
	}
	for _, name := range r.task.Cloudflare.SRVNames {
		if rec, ok := r.records[name+"|SRV"]; ok {
			list = append(list, rec)
		}
	}
	return list
}

type webhookProvider struct {
	m    *Manager
	task Task
	port uint16 // 来源为 STUN 规则时的映射端口，供 #{port}/#{address} 使用
}

func (p *webhookProvider) Sync(ctx context.Context, domain string, ip netip.Addr) (string, error) {
	version := "ipv4"
	if ip.Is6() {
		version = "ipv6"
	}
	update := publish.Update{
		RuleID: p.task.ID, RuleName: p.task.Name, Event: "ddns_update", Transport: "ddns",
		Address: ip.String(), Port: p.port, Domain: domain, IPVersion: version, Checked: p.m.now().UTC(),
	}
	hook := p.task.Webhook.toPublish()
	observe := func(a publish.WebhookAttempt) {
		if a.Stage == "retry" {
			wait := time.Duration(a.RetryInMS) * time.Millisecond
			p.m.logs.append(p.task.ID, "warn", "webhook",
				fmt.Sprintf("%s Webhook 第 %d/%d 次失败，%s 后重试", domain, a.Number, a.Total, wait), p.task.secrets())
		}
	}
	if _, err := p.m.sendWebhook(ctx, hook, update, observe); err != nil {
		return "", err
	}
	return resultUpdated, nil
}
