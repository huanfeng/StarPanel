// Package proxy 提供简易 Web 反向代理：按 Host 与路径前缀把请求转发到上游，
// 支持 HTTPS（SNI 选证书）、访问控制、Basic 认证与 WebSocket。
package proxy

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

var ErrNotFound = errors.New("站点不存在")

type Options struct {
	Path string
	// Certs 是可选的证书提供者（如 ACME）；为 nil 时只使用文件证书。
	Certs CertProvider
	// ACMEChallenge 可选：在 HTTP(80) 监听上、站点路由与 HTTPS 跳转之前，
	// 应答 /.well-known/acme-challenge/{token}（HTTP-01）。ok 为 false 时继续原流程。
	ACMEChallenge func(host, token string) (keyAuth string, ok bool)

	// 以下字段供测试注入，生产环境留空即可。
	// Listen 默认 net.Listen。
	Listen func(network, addr string) (net.Listener, error)
	// LocalAddrs 返回本机地址（用于防自环），默认读取网卡。
	LocalAddrs func() []netip.Addr
	// Resolve 解析上游主机名（用于防自环），默认使用系统解析器（2 秒超时）。
	Resolve func(host string) []netip.Addr
	Now     func() time.Time
}

// View 把站点与其运行状态放在一起。
type View struct {
	Site   PublicSite `json:"site"`
	Status SiteStatus `json:"status"`
}

// ListenerStatus 描述一个监听的状态。State: listening / error。
type ListenerStatus struct {
	Name    string `json:"name"`    // http / https
	Network string `json:"network"` // tcp4 / tcp6
	Addr    string `json:"addr"`    // 已监听时为实际地址
	State   string `json:"state"`
	Error   string `json:"error,omitempty"`
}

type Status struct {
	Listeners []ListenerStatus `json:"listeners"`
}

type endpoint struct{ name, network, addr string }

func (e endpoint) key() string { return e.name + "|" + e.network + "|" + e.addr }

type listener struct {
	ep     endpoint
	srv    *http.Server
	status ListenerStatus
	done   chan struct{}
}

const hopHeader = "X-Starpanel-Hop"

type Manager struct {
	ctx    context.Context
	cancel context.CancelFunc
	opts   Options
	now    func() time.Time
	ops    sync.Mutex
	mu     sync.RWMutex

	settings  Settings
	sites     []Site
	stats     map[string]*siteStats
	listeners []*listener

	router    atomic.Pointer[router]
	httpsPort atomic.Int32
	log       *eventLog
	certs     *certStore
	transport [2]*http.Transport // 0 校验上游证书，1 跳过校验
	hop       string
	limiter   *authLimiter
	authSem   chan struct{}
}

func Open(parent context.Context, opts Options) (*Manager, error) {
	settings, sites, err := readConfig(opts.Path)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	m := &Manager{ctx: ctx, cancel: cancel, opts: opts, now: opts.Now, settings: settings, sites: sites,
		stats: map[string]*siteStats{}}
	if m.now == nil {
		m.now = time.Now
	}
	var token [12]byte
	_, _ = rand.Read(token[:])
	m.hop = hex.EncodeToString(token[:])
	m.log = newEventLog(m.now)
	m.limiter = newAuthLimiter(m.now)
	m.authSem = make(chan struct{}, authMaxConcurrent)
	m.transport = [2]*http.Transport{newTransport(false), newTransport(true)}
	m.certs = newCertStore(opts.Certs, m.log, m.siteCertFiles, m.defaultCertFiles)
	m.rebuildLocked()
	m.ops.Lock()
	m.reconcile()
	m.ops.Unlock()
	return m, nil
}

func newTransport(insecure bool) *http.Transport {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	return &http.Transport{
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 120 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		ExpectContinueTimeout: time.Second,
		MaxIdleConnsPerHost:   32,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: insecure, MinVersion: tls.VersionTLS12},
	}
}

func (m *Manager) Close() {
	m.ops.Lock()
	defer m.ops.Unlock()
	m.cancel()
	m.stopAll()
	for _, t := range m.transport {
		t.CloseIdleConnections()
	}
}

// Reload 重新读取证书文件并重试失败的监听。
func (m *Manager) Reload() {
	m.ops.Lock()
	defer m.ops.Unlock()
	if m.ctx.Err() != nil {
		return
	}
	m.certs.Reload()
	m.reconcile()
}

func (m *Manager) Settings() Settings {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.settings
}

func (m *Manager) Status() Status {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.statusLocked()
}

func (m *Manager) statusLocked() Status {
	st := Status{Listeners: []ListenerStatus{}}
	for _, l := range m.listeners {
		st.Listeners = append(st.Listeners, l.status)
	}
	return st
}

func (m *Manager) List() []View {
	m.mu.RLock()
	defer m.mu.RUnlock()
	result := make([]View, 0, len(m.sites))
	for _, s := range m.sites {
		result = append(result, m.viewLocked(s))
	}
	return result
}

func (m *Manager) viewLocked(s Site) View {
	v := View{Site: s.public()}
	if st := m.stats[s.ID]; st != nil {
		v.Status = st.snapshot()
	}
	return v
}

func (m *Manager) Logs() []Event { return m.log.list() }

// SetSettings 校验并保存全局设置，随后动态启停监听。端口占用等监听错误不会作为错误返回，
// 而是体现在 Status 里。
func (m *Manager) SetSettings(s Settings) (Status, error) {
	m.ops.Lock()
	defer m.ops.Unlock()
	if m.ctx.Err() != nil {
		return Status{}, errors.New("反向代理服务正在停止")
	}
	if err := s.normalize(true); err != nil {
		return Status{}, err
	}
	m.mu.RLock()
	sites := slices.Clone(m.sites)
	m.mu.RUnlock()
	for _, site := range sites {
		if site.Enabled && m.selfLoop(site.Upstream, s) {
			return Status{}, fmt.Errorf("站点 %q 的上游指向代理自身的监听端口，会造成请求自环", site.Name)
		}
	}
	if err := writeConfig(m.opts.Path, s, sites); err != nil {
		return Status{}, fmt.Errorf("保存设置失败: %w", err)
	}
	m.mu.Lock()
	m.settings = s
	m.mu.Unlock()
	m.log.add("info", "config", "全局设置已更新")
	m.rebuildLocked()
	m.reconcile()
	return m.Status(), nil
}

func (m *Manager) Create(site Site) (View, error) {
	var id [12]byte
	_, _ = rand.Read(id[:])
	site.ID = hex.EncodeToString(id[:])
	return m.save(site.ID, &site, true)
}

func (m *Manager) Update(id string, site Site) (View, error) {
	site.ID = id
	return m.save(id, &site, false)
}

func (m *Manager) Delete(id string) error {
	_, err := m.save(id, nil, false)
	return err
}

func (m *Manager) SetEnabled(id string, enabled bool) (View, error) {
	m.ops.Lock()
	defer m.ops.Unlock()
	m.mu.RLock()
	i := slices.IndexFunc(m.sites, func(s Site) bool { return s.ID == id })
	var site Site
	if i >= 0 {
		site = m.sites[i].clone()
	}
	m.mu.RUnlock()
	if i < 0 {
		return View{}, ErrNotFound
	}
	if site.Enabled == enabled {
		m.mu.RLock()
		defer m.mu.RUnlock()
		return m.viewLocked(site), nil
	}
	site.Enabled = enabled
	return m.saveLocked(id, &site, false)
}

func (m *Manager) save(id string, proposed *Site, create bool) (View, error) {
	m.ops.Lock()
	defer m.ops.Unlock()
	return m.saveLocked(id, proposed, create)
}

func (m *Manager) saveLocked(id string, proposed *Site, create bool) (View, error) {
	if m.ctx.Err() != nil {
		return View{}, errors.New("反向代理服务正在停止")
	}
	m.mu.RLock()
	current := slices.Clone(m.sites)
	settings := m.settings
	m.mu.RUnlock()
	index := slices.IndexFunc(current, func(s Site) bool { return s.ID == id })
	if create && index >= 0 {
		return View{}, errors.New("站点 ID 已存在，请重试")
	}
	if !create && index < 0 {
		return View{}, ErrNotFound
	}
	var old Site
	if index >= 0 {
		old = current[index]
	}
	if proposed != nil {
		*proposed = proposed.clone()
		if !create {
			proposed.preserveSecrets(old)
		} else if b := proposed.Access.BasicAuth; b != nil {
			b.PasswordHash = ""
		}
		if err := proposed.normalize(true); err != nil {
			return View{}, err
		}
		if other, host, hit := findConflict(*proposed, current); hit {
			return View{}, fmt.Errorf("域名 %q 与站点 %q 在相同路径前缀下冲突", host, other.Name)
		}
		if proposed.Enabled && m.selfLoop(proposed.Upstream, settings) {
			return View{}, errors.New("上游指向代理自身的监听端口，会造成请求自环")
		}
	}
	var desired []Site
	switch {
	case create:
		if len(current) >= maxSites {
			return View{}, fmt.Errorf("最多管理 %d 个站点", maxSites)
		}
		desired = append(current, *proposed)
	case proposed == nil:
		desired = slices.Delete(current, index, index+1)
	default:
		current[index] = *proposed
		desired = current
	}
	if err := writeConfig(m.opts.Path, settings, desired); err != nil {
		return View{}, fmt.Errorf("保存站点失败: %w", err)
	}
	m.mu.Lock()
	m.sites = desired
	if proposed == nil {
		delete(m.stats, id)
	}
	m.mu.Unlock()
	switch {
	case proposed == nil:
		m.log.add("info", "config", fmt.Sprintf("站点 %q 已删除", old.Name))
	case create:
		m.log.add("info", "config", fmt.Sprintf("站点 %q 已创建", proposed.Name))
	case old.Enabled != proposed.Enabled:
		state := "停用"
		if proposed.Enabled {
			state = "启用"
		}
		m.log.add("info", "config", fmt.Sprintf("站点 %q 已%s", proposed.Name, state))
	default:
		m.log.add("info", "config", fmt.Sprintf("站点 %q 配置已更新", proposed.Name))
	}
	m.rebuildLocked()
	if proposed == nil {
		return View{}, nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.viewLocked(*proposed), nil
}

// rebuildLocked 由当前设置与站点重新编译路由表（调用方持有 ops 或处于初始化阶段）。
func (m *Manager) rebuildLocked() {
	m.mu.Lock()
	routes := make([]*route, 0, len(m.sites))
	for _, site := range m.sites {
		if !site.Enabled {
			continue
		}
		stats := m.stats[site.ID]
		if stats == nil {
			stats = &siteStats{}
			m.stats[site.ID] = stats
		}
		rt, err := m.buildRoute(site, stats)
		if err != nil {
			m.log.add("error", "config", fmt.Sprintf("站点 %q 无法启用: %v", site.Name, err))
			continue
		}
		routes = append(routes, rt)
	}
	for _, site := range m.sites {
		if m.stats[site.ID] == nil {
			m.stats[site.ID] = &siteStats{}
		}
	}
	redirect := m.settings.RedirectHTTPToHTTPS
	m.mu.Unlock()
	m.router.Store(newRouter(routes, redirect))
}

func (m *Manager) siteCertFiles(host string) (string, string) {
	if rt := m.router.Load(); rt != nil {
		return rt.certFiles(host)
	}
	return "", ""
}

func (m *Manager) defaultCertFiles() (string, string) {
	s := m.Settings()
	return s.DefaultCertFile, s.DefaultKeyFile
}

// endpoints 由设置计算期望的监听。
func (s Settings) endpoints() []endpoint {
	var out []endpoint
	add := func(name, listen string) {
		_, ap, err := normalizeListen(listen)
		if listen == "" || err != nil {
			return
		}
		port := strconv.Itoa(int(ap.Port()))
		addr := ap.Addr()
		if addr.IsValid() && addr.Is6() && !addr.Is4In6() {
			out = append(out, endpoint{name, "tcp6", net.JoinHostPort(addr.String(), port)})
			return
		}
		host := "0.0.0.0"
		if addr.IsValid() && !addr.IsUnspecified() {
			host = addr.String()
		}
		out = append(out, endpoint{name, "tcp4", net.JoinHostPort(host, port)})
		if s.ListenIPv6 {
			out = append(out, endpoint{name, "tcp6", net.JoinHostPort("::", port)})
		}
	}
	add("http", s.HTTPListen)
	add("https", s.HTTPSListen)
	return out
}

// reconcile 让实际监听与设置一致：保留未变化且正常的，停掉多余或出错的，启动缺少的。
func (m *Manager) reconcile() {
	m.mu.RLock()
	settings := m.settings
	m.mu.RUnlock()
	want := settings.endpoints()
	var keep []*listener
	var stop []*listener
	m.mu.RLock()
	for _, l := range m.listeners {
		if l.srv != nil && l.status.State == "listening" && slices.Contains(want, l.ep) {
			keep = append(keep, l)
		} else {
			stop = append(stop, l)
		}
	}
	m.mu.RUnlock()
	for _, l := range stop {
		m.stopListener(l)
	}
	if len(want) == 0 && len(stop) > 0 {
		m.log.add("info", "listener", "反向代理已停止监听")
	}
	next := make([]*listener, 0, len(want))
	for _, ep := range want {
		if i := slices.IndexFunc(keep, func(l *listener) bool { return l.ep == ep }); i >= 0 {
			next = append(next, keep[i])
			continue
		}
		next = append(next, m.startListener(ep))
	}
	m.mu.Lock()
	m.listeners = next
	m.mu.Unlock()
	m.updateHTTPSPort()
}

func (m *Manager) updateHTTPSPort() {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var port int32
	for _, l := range m.listeners {
		if l.ep.name == "https" && l.status.State == "listening" {
			if _, p, err := net.SplitHostPort(l.status.Addr); err == nil {
				n, _ := strconv.Atoi(p)
				port = int32(n)
				break
			}
		}
	}
	m.httpsPort.Store(port)
}

func (m *Manager) listen(network, addr string) (net.Listener, error) {
	if m.opts.Listen != nil {
		return m.opts.Listen(network, addr)
	}
	return net.Listen(network, addr)
}

func (m *Manager) startListener(ep endpoint) *listener {
	l := &listener{ep: ep, status: ListenerStatus{Name: ep.name, Network: ep.network, Addr: ep.addr}}
	ln, err := m.listen(ep.network, ep.addr)
	if err != nil {
		l.status.State, l.status.Error = "error", err.Error()
		m.log.add("error", "listener", fmt.Sprintf("%s 监听 %s 失败: %v", ep.name, ep.addr, err))
		return l
	}
	l.status.Addr, l.status.State = ln.Addr().String(), "listening"
	srv := &http.Server{
		Handler:           http.HandlerFunc(m.serve),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	l.srv, l.done = srv, make(chan struct{})
	https := ep.name == "https"
	if https {
		srv.TLSConfig = &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: m.certs.GetCertificate,
			NextProtos:     []string{"h2", "http/1.1"},
		}
	}
	go func() {
		defer close(l.done)
		var err error
		if https {
			err = srv.ServeTLS(ln, "", "")
		} else {
			err = srv.Serve(ln)
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			m.mu.Lock()
			l.status.State, l.status.Error = "error", err.Error()
			m.mu.Unlock()
			m.log.add("error", "listener", fmt.Sprintf("%s 监听 %s 异常退出: %v", ep.name, l.status.Addr, err))
		}
	}()
	m.log.add("info", "listener", fmt.Sprintf("%s 开始监听 %s", ep.name, l.status.Addr))
	return l
}

func (m *Manager) stopListener(l *listener) {
	if l.srv == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := l.srv.Shutdown(ctx); err != nil {
		_ = l.srv.Close()
	}
	<-l.done
	m.mu.RLock()
	addr := l.status.Addr
	m.mu.RUnlock()
	m.log.add("info", "listener", fmt.Sprintf("%s 已停止监听 %s", l.ep.name, addr))
}

func (m *Manager) stopAll() {
	m.mu.Lock()
	all := m.listeners
	m.listeners = nil
	m.mu.Unlock()
	for _, l := range all {
		m.stopListener(l)
	}
	m.httpsPort.Store(0)
}

// 以下为防自环。

func (m *Manager) localAddrs() []netip.Addr {
	if m.opts.LocalAddrs != nil {
		return m.opts.LocalAddrs()
	}
	var out []netip.Addr
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr().Unmap())
		}
	}
	return out
}

func (m *Manager) resolve(host string) []netip.Addr {
	if m.opts.Resolve != nil {
		return m.opts.Resolve(host)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	addrs, _ := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	return addrs
}

// selfLoop 判断上游是否指向代理自身的监听地址。
func (m *Manager) selfLoop(upstream string, s Settings) bool {
	u, err := parseUpstream(upstream)
	if err != nil {
		return false
	}
	port, _ := strconv.Atoi(u.Port())
	var targets []netip.AddrPort
	for _, listen := range []string{s.HTTPListen, s.HTTPSListen} {
		if _, ap, err := normalizeListen(listen); err == nil && listen != "" && ap.Port() != 0 && int(ap.Port()) == port {
			targets = append(targets, ap)
		}
	}
	if len(targets) == 0 {
		return false
	}
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil {
		ips = []netip.Addr{ip.Unmap()}
	} else {
		ips = m.resolve(u.Hostname())
		if u.Hostname() == "localhost" {
			ips = append(ips, netip.MustParseAddr("127.0.0.1"))
		}
	}
	local := m.localAddrs()
	isLocal := func(ip netip.Addr) bool {
		return ip.IsLoopback() || ip.IsUnspecified() || slices.Contains(local, ip)
	}
	for _, ip := range ips {
		ip = ip.Unmap()
		for _, t := range targets {
			switch {
			case !t.Addr().IsValid() || t.Addr().IsUnspecified():
				if isLocal(ip) {
					return true
				}
			case ip == t.Addr():
				return true
			case ip.IsUnspecified() && t.Addr().IsLoopback():
				return true
			}
		}
	}
	return false
}
