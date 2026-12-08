// Package acme 提供 ACME 自动证书：申请、续期，并作为 proxy 的 CertProvider。
package acme

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// minRetryGap 是同一证书失败后的最短重试间隔（对 Let's Encrypt 速率限制友好）。
	minRetryGap     = 10 * time.Minute
	backoffStart    = time.Minute
	backoffMax      = 6 * time.Hour
	issueTimeout    = 15 * time.Minute
	redactedSecret  = "[已隐藏]"
	maxErrorMessage = 900
)

var ErrNotFound = errors.New("证书不存在")

// Options 配置 Manager。Dir 与 ConfigPath 必填；其余为测试注入。
type Options struct {
	// Dir 保存账号私钥、注册信息与各证书 PEM（目录 0700，文件 0600）。
	Dir string
	// ConfigPath 是设置与证书列表的 JSON 文件。
	ConfigPath string

	HTTPClient *http.Client
	// AllowInsecureDirectory 允许自定义 CA 使用 http 目录地址（仅测试）。
	AllowInsecureDirectory bool
	Now                    func() time.Time
	After                  func(time.Duration) <-chan time.Time
	// Obtain 替换默认的 lego 签发实现。
	Obtain func(ctx context.Context, req ObtainRequest) (*Issued, error)
}

// CertStatus 是证书的运行状态。State: pending / issuing / valid / error。
type CertStatus struct {
	State       string    `json:"state"`
	NotBefore   time.Time `json:"not_before,omitzero"`
	NotAfter    time.Time `json:"not_after,omitzero"`
	Issuer      string    `json:"issuer,omitempty"`
	LastError   string    `json:"last_error,omitempty"`
	LastAttempt time.Time `json:"last_attempt,omitzero"`
	NextRenew   time.Time `json:"next_renew,omitzero"`
	Serial      string    `json:"serial,omitempty"`
}

// View 把证书配置与其状态放在一起。
type View struct {
	Cert   PublicCertificate `json:"cert"`
	Status CertStatus        `json:"status"`
}

type entry struct {
	cert    Certificate
	state   certState
	loaded  *loadedCert
	issuing bool
	force   bool
	cancel  context.CancelFunc
}

type Manager struct {
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	opts   Options
	now    func() time.Time
	after  func(time.Duration) <-chan time.Time
	obtain func(context.Context, ObtainRequest) (*Issued, error)

	mu       sync.Mutex
	settings Settings
	entries  []*entry

	index  atomic.Pointer[certIndex]
	log    *eventLog
	http01 *http01Store
	wake   chan struct{}

	obtainMu sync.Mutex // 串行化签发，也覆盖被取消后仍在后台收尾的 lego 调用
	acct     *account   // 仅在 obtainMu 保护下访问
}

func Open(parent context.Context, opts Options) (*Manager, error) {
	if opts.Dir == "" || opts.ConfigPath == "" {
		return nil, errors.New("acme: Dir 与 ConfigPath 不能为空")
	}
	saved, err := readConfig(opts.ConfigPath, opts.AllowInsecureDirectory)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(opts.Dir, 0700); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	m := &Manager{
		ctx: ctx, cancel: cancel, done: make(chan struct{}), opts: opts,
		now: opts.Now, after: opts.After, obtain: opts.Obtain, settings: saved.Settings,
		wake: make(chan struct{}, 1),
	}
	if m.now == nil {
		m.now = time.Now
	}
	if m.after == nil {
		m.after = time.After
	}
	if m.obtain == nil {
		m.obtain = m.legoObtain
	}
	m.log = newEventLog(m.now)
	m.http01 = newHTTP01Store(m.now)
	for _, c := range saved.Certs {
		e := &entry{cert: c, state: saved.State[c.ID]}
		if data, err := os.ReadFile(m.pemPath(c.ID)); err == nil {
			if l, err := parseLoaded(data); err == nil {
				e.loaded = l
			} else {
				m.log.add("warn", "cert", fmt.Sprintf("证书 %s 的 PEM 文件无效，将重新签发: %v", c.ID, err))
			}
		}
		m.entries = append(m.entries, e)
	}
	m.loadAccount()
	m.rebuildIndexLocked()
	go m.loop()
	return m, nil
}

// Close 停止后台调度。进行中的签发会被放弃，结果不会落盘。
func (m *Manager) Close() {
	m.cancel()
	<-m.done
}

func (m *Manager) pemPath(id string) string { return filepath.Join(m.opts.Dir, id+".pem") }

func (m *Manager) kick() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// ---- 对外 API ----

func (m *Manager) Settings() PublicSettings {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.settings.public()
}

func (m *Manager) SetSettings(s Settings) (PublicSettings, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s = s.clone()
	s.preserveSecrets(m.settings)
	if err := s.normalize(m.opts.AllowInsecureDirectory); err != nil {
		return PublicSettings{}, err
	}
	if s.Enabled && s.CloudflareToken == nil {
		for _, e := range m.entries {
			if e.cert.Enabled && e.cert.Challenge == ChallengeDNS01 {
				return PublicSettings{}, errors.New("存在启用的 dns-01 证书，需要设置 Cloudflare API Token")
			}
		}
	}
	old := m.settings
	m.settings = s
	if err := m.saveLocked(); err != nil {
		m.settings = old
		return PublicSettings{}, err
	}
	m.log.add("info", "config", "ACME 设置已更新")
	m.kick()
	return s.public(), nil
}

func (m *Manager) List() []View {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]View, 0, len(m.entries))
	for _, e := range m.entries {
		out = append(out, m.viewLocked(e))
	}
	return out
}

func (m *Manager) Create(c Certificate) (View, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.entries) >= maxCerts {
		return View{}, fmt.Errorf("最多配置 %d 个证书", maxCerts)
	}
	c = c.clone()
	if err := c.normalize(); err != nil {
		return View{}, err
	}
	if err := m.validateLocked(c, ""); err != nil {
		return View{}, err
	}
	c.ID = newID()
	e := &entry{cert: c}
	m.entries = append(m.entries, e)
	if err := m.saveLocked(); err != nil {
		m.entries = m.entries[:len(m.entries)-1]
		return View{}, err
	}
	m.log.add("info", "config", fmt.Sprintf("已添加证书 %s (%s)", strings.Join(c.Domains, ","), c.Challenge))
	m.kick()
	return m.viewLocked(e), nil
}

func (m *Manager) Update(id string, c Certificate) (View, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.findLocked(id)
	if e == nil {
		return View{}, ErrNotFound
	}
	return m.updateLocked(e, c)
}

func (m *Manager) SetEnabled(id string, enabled bool) (View, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.findLocked(id)
	if e == nil {
		return View{}, ErrNotFound
	}
	c := e.cert.clone()
	c.Enabled = enabled
	return m.updateLocked(e, c)
}

func (m *Manager) Delete(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.findLocked(id)
	if e == nil {
		return ErrNotFound
	}
	old := slices.Clone(m.entries)
	m.entries = slices.DeleteFunc(m.entries, func(x *entry) bool { return x == e })
	if err := m.saveLocked(); err != nil {
		m.entries = old
		return err
	}
	if e.cancel != nil {
		e.cancel()
	}
	if err := os.Remove(m.pemPath(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
		m.log.add("warn", "config", fmt.Sprintf("删除证书文件失败: %v", err))
	}
	m.rebuildIndexLocked()
	m.log.add("info", "config", fmt.Sprintf("已删除证书 %s", strings.Join(e.cert.Domains, ",")))
	return nil
}

// RunNow 请求立即签发/续期。距上次失败不足 10 分钟时拒绝（速率限制保护）。
func (m *Manager) RunNow(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.findLocked(id)
	if e == nil {
		return ErrNotFound
	}
	if !m.settings.Enabled {
		return errors.New("ACME 未启用")
	}
	if !e.cert.Enabled {
		return errors.New("证书未启用")
	}
	if e.issuing || e.force {
		return errors.New("该证书正在签发或已排队")
	}
	if e.state.LastError != "" {
		if wait := e.state.LastAttempt.Add(minRetryGap).Sub(m.now()); wait > 0 {
			return fmt.Errorf("距上次失败不足 %d 分钟，请约 %d 分钟后重试", int(minRetryGap/time.Minute), int((wait+time.Minute-1)/time.Minute))
		}
	}
	e.force = true
	m.log.add("info", "issue", fmt.Sprintf("已请求立即签发 %s", strings.Join(e.cert.Domains, ",")))
	m.kick()
	return nil
}

func (m *Manager) Logs() []Event { return m.log.list() }

// ---- 内部：配置变更 ----

func (m *Manager) findLocked(id string) *entry {
	for _, e := range m.entries {
		if e.cert.ID == id {
			return e
		}
	}
	return nil
}

func (m *Manager) validateLocked(c Certificate, selfID string) error {
	if !c.Enabled {
		return nil
	}
	if c.Challenge == ChallengeDNS01 && m.settings.CloudflareToken == nil {
		return errors.New("dns-01 需要先设置 Cloudflare API Token")
	}
	for _, o := range m.entries {
		if o.cert.ID == selfID || !o.cert.Enabled {
			continue
		}
		for _, d := range c.Domains {
			if slices.Contains(o.cert.Domains, d) {
				return fmt.Errorf("域名 %q 已存在于另一个启用的证书中", d)
			}
		}
	}
	return nil
}

func (m *Manager) updateLocked(e *entry, c Certificate) (View, error) {
	c = c.clone()
	c.ID = e.cert.ID
	if err := c.normalize(); err != nil {
		return View{}, err
	}
	if err := m.validateLocked(c, e.cert.ID); err != nil {
		return View{}, err
	}
	oldCert, oldState := e.cert, e.state
	e.cert = c
	changed := !sameTarget(oldCert, c)
	if changed {
		// 目标变化：清除失败计数，但失败后的 10 分钟保护仍然有效。
		e.state.Fails = 0
		e.state.NextTry = time.Time{}
		if e.state.LastError != "" {
			e.state.NextTry = e.state.LastAttempt.Add(minRetryGap)
		}
		e.state.LastError = ""
	}
	if err := m.saveLocked(); err != nil {
		e.cert, e.state = oldCert, oldState
		return View{}, err
	}
	if changed && e.cancel != nil {
		e.cancel()
	}
	m.rebuildIndexLocked()
	m.log.add("info", "config", fmt.Sprintf("已更新证书 %s", strings.Join(c.Domains, ",")))
	m.kick()
	return m.viewLocked(e), nil
}

func sameTarget(a, b Certificate) bool {
	return a.Challenge == b.Challenge && sameSet(a.Domains, b.Domains)
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for _, x := range a {
		if !slices.Contains(b, x) {
			return false
		}
	}
	return true
}

func (m *Manager) saveLocked() error {
	p := persisted{Version: 1, Settings: m.settings, State: map[string]certState{}}
	for _, e := range m.entries {
		p.Certs = append(p.Certs, e.cert)
		if e.state != (certState{}) {
			p.State[e.cert.ID] = e.state
		}
	}
	return writeConfig(m.opts.ConfigPath, p)
}

func (m *Manager) rebuildIndexLocked() {
	ix := &certIndex{exact: map[string]*loadedCert{}, wildcard: map[string]*loadedCert{}}
	for _, e := range m.entries {
		if !e.cert.Enabled || e.loaded == nil {
			continue
		}
		for _, d := range e.cert.Domains {
			if slices.Contains(e.loaded.names, d) {
				ix.add(d, e.loaded)
			}
		}
	}
	m.index.Store(ix)
}

// ---- 内部：状态 ----

// renewAt 是证书应开始续期的时间：到期前 renew_before_days，
// 但不早于证书寿命的 2/3 处（避免短期证书立刻进入续期循环）。
func (m *Manager) renewAt(l *loadedCert) time.Time {
	before := time.Duration(m.settings.RenewBeforeDays) * 24 * time.Hour
	if life := l.notAfter.Sub(l.notBefore); before > life/3 {
		before = life / 3
	}
	return l.notAfter.Add(-before)
}

// dueLocked 返回该证书下次应尝试签发的时间；零值表示立即。ok 为 false 表示不调度。
func (m *Manager) dueLocked(e *entry) (at time.Time, ok bool) {
	if !m.settings.Enabled || !e.cert.Enabled {
		return time.Time{}, false
	}
	if e.loaded != nil && sameSet(e.loaded.names, e.cert.Domains) {
		at = m.renewAt(e.loaded)
	}
	if e.state.NextTry.After(at) {
		at = e.state.NextTry
	}
	return at, true
}

func (m *Manager) viewLocked(e *entry) View {
	now := m.now()
	st := CertStatus{LastError: e.state.LastError, LastAttempt: e.state.LastAttempt}
	usable := false
	if l := e.loaded; l != nil {
		st.NotBefore, st.NotAfter, st.Issuer, st.Serial = l.notBefore, l.notAfter, l.issuer, l.serial
		usable = now.Before(l.notAfter) && sameSet(l.names, e.cert.Domains)
	}
	switch {
	case e.issuing:
		st.State = "issuing"
	case usable:
		st.State = "valid"
	case e.state.LastError != "":
		st.State = "error"
	default:
		st.State = "pending"
	}
	if at, ok := m.dueLocked(e); ok {
		if at.Before(now) {
			at = now
		}
		st.NextRenew = at
	}
	return View{Cert: e.cert.public(), Status: st}
}

// ---- 内部：调度 ----

func (m *Manager) loop() {
	defer close(m.done)
	for {
		wait := m.runDue()
		select {
		case <-m.ctx.Done():
			return
		case <-m.wake:
		case <-m.after(wait):
		}
	}
}

// runDue 依次（串行）签发所有到期证书，返回距下一次检查的等待时间。
func (m *Manager) runDue() time.Duration {
	for m.ctx.Err() == nil {
		e, wait := m.pickDue()
		if e == nil {
			return wait
		}
		m.issue(e)
	}
	return time.Hour
}

func (m *Manager) pickDue() (*entry, time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	next := time.Duration(m.settings.CheckIntervalHours) * time.Hour
	var best *entry
	var bestAt time.Time
	for _, e := range m.entries {
		at, ok := m.dueLocked(e)
		if !ok {
			continue
		}
		if e.force {
			at = time.Time{}
		}
		if !at.After(now) {
			if best == nil || at.Before(bestAt) {
				best, bestAt = e, at
			}
		} else if d := at.Sub(now); d < next {
			next = d
		}
	}
	return best, max(next, time.Second)
}

func retryDelay(fails int) time.Duration {
	d := backoffStart
	for i := 1; i < fails && d < backoffMax; i++ {
		d *= 2
	}
	return max(min(d, backoffMax), minRetryGap)
}

func (m *Manager) issue(e *entry) {
	m.mu.Lock()
	cert, settings := e.cert.clone(), m.settings.clone()
	ictx, cancel := context.WithTimeout(m.ctx, issueTimeout)
	e.issuing, e.force, e.cancel = true, false, cancel
	m.mu.Unlock()
	defer cancel()
	names := strings.Join(cert.Domains, ",")
	m.log.add("info", "issue", fmt.Sprintf("开始为 %s 签发证书 (%s)", names, cert.Challenge))
	iss, err := m.runObtain(ictx, ObtainRequest{
		Domains: slices.Clone(cert.Domains), Challenge: cert.Challenge,
		DirectoryURL: settings.directory(), Email: settings.Email, Settings: settings,
	})
	m.finish(e, cert, settings, iss, err)
}

func (m *Manager) runObtain(ctx context.Context, req ObtainRequest) (*Issued, error) {
	type result struct {
		iss *Issued
		err error
	}
	ch := make(chan result, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				ch <- result{nil, fmt.Errorf("签发异常: %v", r)}
			}
		}()
		// 锁放在协程内：即使调用方因 ctx 取消已经返回，仍在后台收尾的 lego 调用
		// 也会持有锁，下一次签发必须等它结束，避免并发读写 m.acct 与 HTTP-01 挑战表。
		m.obtainMu.Lock()
		defer m.obtainMu.Unlock()
		if err := ctx.Err(); err != nil {
			ch <- result{nil, err}
			return
		}
		iss, err := m.obtain(ctx, req)
		ch <- result{iss, err}
	}()
	select {
	case r := <-ch:
		return r.iss, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (m *Manager) finish(e *entry, cert Certificate, settings Settings, iss *Issued, obtainErr error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e.issuing, e.cancel = false, nil
	if m.ctx.Err() != nil {
		return
	}
	names := strings.Join(cert.Domains, ",")
	if !slices.Contains(m.entries, e) || !sameTarget(e.cert, cert) {
		m.log.add("info", "issue", fmt.Sprintf("证书 %s 的配置在签发期间已变更或删除，丢弃本次结果", names))
		return
	}
	now := m.now()
	e.state.LastAttempt = now
	var loaded *loadedCert
	err := obtainErr
	if err == nil {
		loaded, err = m.install(e.cert, iss)
	}
	if err != nil {
		msg := redact(err.Error(), settings.secrets())
		if len(msg) > maxErrorMessage {
			msg = strings.ToValidUTF8(msg[:maxErrorMessage], "")
		}
		e.state.Fails++
		e.state.LastError = msg
		e.state.NextTry = now.Add(retryDelay(e.state.Fails))
		m.log.add("error", "issue", fmt.Sprintf("为 %s 签发失败 (第 %d 次，%s 后重试): %s", names, e.state.Fails,
			e.state.NextTry.Sub(now).Round(time.Second), msg))
	} else {
		e.loaded = loaded
		e.state = certState{LastAttempt: now}
		m.rebuildIndexLocked()
		m.log.add("info", "issue", fmt.Sprintf("已为 %s 签发证书，有效期至 %s", names, loaded.notAfter.Format(time.RFC3339)))
	}
	if err := m.saveLocked(); err != nil {
		m.log.add("error", "config", "保存 ACME 状态失败: "+err.Error())
	}
}

// install 校验并落盘（原子替换）签发结果。
func (m *Manager) install(c Certificate, iss *Issued) (*loadedCert, error) {
	if iss == nil || len(iss.CertPEM) == 0 || len(iss.KeyPEM) == 0 {
		return nil, errors.New("签发结果为空")
	}
	var buf bytes.Buffer
	buf.Write(bytes.TrimSpace(iss.CertPEM))
	buf.WriteByte('\n')
	buf.Write(bytes.TrimSpace(iss.KeyPEM))
	buf.WriteByte('\n')
	l, err := parseLoaded(buf.Bytes())
	if err != nil {
		return nil, fmt.Errorf("签发结果无效: %w", err)
	}
	if !sameSet(l.names, c.Domains) {
		return nil, fmt.Errorf("签发的证书域名 %v 与配置 %v 不一致", l.names, c.Domains)
	}
	if err := writeFileAtomic(m.pemPath(c.ID), buf.Bytes()); err != nil {
		return nil, fmt.Errorf("保存证书失败: %w", err)
	}
	return l, nil
}

func redact(msg string, secrets []string) string {
	for _, s := range secrets {
		if s != "" {
			msg = strings.ReplaceAll(msg, s, redactedSecret)
		}
	}
	return msg
}

// 编译期保证 Manager 满足 proxy.CertProvider。
var _ interface {
	GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error)
} = (*Manager)(nil)
