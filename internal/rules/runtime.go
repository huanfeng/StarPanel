package rules

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"starpanel/internal/firewall"
	"starpanel/internal/natpmp"
	"starpanel/internal/publish"
	"starpanel/internal/stun"
	"starpanel/internal/tcpmap"
	"starpanel/internal/udpmap"
	"starpanel/internal/upnp"
)

type mapper interface {
	Addr() net.Addr
	Check()
	Close()
	Done() <-chan struct{}
	SetServers([]string)
}

type running struct {
	mapper
	cancel  context.CancelFunc
	release func()
	lease   *natpmp.Lease
	upnp    *upnp.Lease
	allow   *firewall.Rule
	jobs    sync.WaitGroup
}

func (r *running) stop() error {
	r.cancel()
	r.mapper.Close()
	r.jobs.Wait()
	if r.lease != nil {
		r.lease.Close()
	}
	if r.upnp != nil {
		r.upnp.Close()
	}
	defer r.release()
	if r.allow != nil {
		return r.allow.Close()
	}
	return nil
}

func (m *Manager) run(ctx context.Context, e *entry) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	var active *running
	stop := func() {
		if active == nil {
			return
		}
		if err := active.stop(); err != nil {
			log.Printf("Rule %s: remove firewall rule: %v", e.rule().ID, err)
			m.record(ctx, e, "error", "lifecycle", "移除防火墙规则失败："+err.Error())
		}
		active = nil
	}
	defer stop()
	var previous netip.AddrPort
	var previousNetwork string
	var requested bool
	for ctx.Err() == nil {
		endpoint, network, err := m.listenEndpoint(e.rule())
		changed := endpoint != previous || network != previousNetwork
		if err != nil || changed {
			stop()
		}
		if err != nil {
			m.runtimeError(ctx, e, network, err)
		} else if active == nil {
			m.update(ctx, e, func(s *Status) {
				clearRuntime(s, network)
				s.Phase = "starting"
			})
			m.record(ctx, e, "info", "lifecycle", "开始绑定本地监听 "+endpoint.String())
			active, err = m.launch(ctx, e, endpoint)
			if err != nil {
				m.runtimeError(ctx, e, network, err)
			}
		} else {
			if e.rule().Mode == "stun" && len(e.rule().STUNServers) == 0 && m.opts.DefaultServers != nil {
				active.SetServers(m.defaultServers(e.rule().Protocol))
			}
			if requested {
				active.Check()
			}
		}
		previous = endpoint
		previousNetwork = network
		requested = false
		var stopped <-chan struct{}
		if active != nil {
			stopped = active.Done()
		}
		select {
		case <-ctx.Done():
		case <-e.check:
			requested = true
		case <-ticker.C:
		case <-stopped:
			stop()
			m.runtimeError(ctx, e, network, errors.New("监听已关闭，将自动重试"))
			select {
			case <-ctx.Done():
			case <-ticker.C:
			case <-e.check:
			}
		}
	}
}

func clearRuntime(s *Status, network string) {
	s.Local, s.Mapped, s.Observer, s.Keepalive = "", "", "", ""
	s.Gateway, s.UPnP, s.Verification, s.HTTPSURL, s.Webhook, s.Error = "", "", "", "", "", ""
	s.UPnPState, s.UPnPExternal, s.UPnPDoubleNAT = "", "", false
	s.Network = network
	s.CheckedAt = time.Time{}
	if s.WebhookState == "sending" || s.WebhookState == "checking" {
		// 监听重建会取消进行中的投递，不能停在「发送中」
		s.WebhookState = ""
	}
}

func (m *Manager) runtimeError(ctx context.Context, e *entry, network string, err error) {
	m.update(ctx, e, func(s *Status) {
		clearRuntime(s, network)
		s.Phase, s.Error = "error", err.Error()
		s.CheckedAt = time.Now().UTC()
	})
	m.record(ctx, e, "error", "lifecycle", "规则运行错误："+err.Error()+"，稍后自动重试")
}

func (m *Manager) listenEndpoint(rule Rule) (netip.AddrPort, string, error) {
	requested := netip.MustParseAddrPort(rule.Listen)
	if rule.Interface == "" && requested.Addr().IsLoopback() {
		return requested, "本机回环", nil
	}
	familyName := "IPv4"
	usable := func(ip netip.Addr) bool { return ip.Is4() }
	if rule.IPVersion != "" {
		familyName = "IPv6"
		usable = func(ip netip.Addr) bool { return ip.Is6() && !ip.Is4In6() && ip.IsGlobalUnicast() }
	}
	if rule.Interface == "" && requested.Addr().IsUnspecified() {
		switch rule.IPVersion {
		case IPv6:
			return requested, "所有 IPv6 地址", nil
		case DualStack:
			return requested, "所有 IPv4 和 IPv6 地址", nil
		}
		// 自动：使用默认路由出口那块网卡的地址，网络切换后下一轮会跟着变化。
		addr, err := m.defaultAddr()
		if err != nil {
			return netip.AddrPort{}, "自动", errors.New("没有找到默认出口网卡的 IPv4，请检查网络或手动指定网卡")
		}
		label := "自动 / " + addr.String()
		for _, iface := range m.interfaces() {
			if slices.Contains(iface.Addresses, addr.String()) {
				label = "自动 / " + iface.Name + " / " + addr.String()
				break
			}
		}
		return netip.AddrPortFrom(addr, requested.Port()), label, nil
	}
	for _, iface := range m.interfaces() {
		if rule.Interface != "" && rule.Interface != iface.Name {
			continue
		}
		for _, address := range iface.Addresses {
			if address == requested.Addr().String() {
				return requested, iface.Name + " / " + address, nil
			}
		}
		if rule.Interface != "" {
			var fallback netip.Addr
			for _, address := range iface.Addresses {
				ip, err := netip.ParseAddr(address)
				if err != nil || !usable(ip) {
					continue
				}
				if !ip.IsLinkLocalUnicast() {
					return netip.AddrPortFrom(ip, requested.Port()), iface.Name + " / " + address, nil
				}
				if !fallback.IsValid() {
					fallback = ip
				}
			}
			if fallback.IsValid() {
				return netip.AddrPortFrom(fallback, requested.Port()), iface.Name + " / " + fallback.String(), nil
			}
		}
	}
	return netip.AddrPort{}, rule.Interface, fmt.Errorf("本地监听地址或网卡暂时没有可用的 %s", familyName)
}

func (m *Manager) admin() netip.AddrPort {
	if m.opts.AdminFunc != nil {
		return m.opts.AdminFunc()
	}
	return m.opts.Admin
}

func (m *Manager) claim(protocol string, endpoint netip.AddrPort) (func(), error) {
	key := binding{protocol, endpoint}
	admin := m.admin()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.bindings[key] || (protocol == "tcp" && (endpoint == admin || endpoint == m.opts.ReservedTCP)) {
		return nil, fmt.Errorf("%s %s 已由其他规则或管理服务使用", protocol, endpoint)
	}
	m.bindings[key] = true
	return func() {
		m.mu.Lock()
		delete(m.bindings, key)
		m.mu.Unlock()
	}, nil
}

func (m *Manager) runRuleScript(ctx context.Context, e *entry, rule Rule, mapped netip.AddrPort, local string) {
	m.record(ctx, e, "info", "script", "公网地址变为 "+mapped.String()+"，开始执行脚本")
	output, err := runScript(ctx, rule, mapped, local)
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		// 失败后清除记录，下一次检测到映射时会重试。
		e.script.reset()
		message := "脚本执行失败：" + err.Error()
		if output != "" {
			message += "；输出：" + output
		}
		m.record(ctx, e, "error", "script", message)
		return
	}
	message := "脚本执行完成"
	if output != "" {
		message += "，输出：" + output
	}
	m.record(ctx, e, "success", "script", message)
}

// selfForward 拒绝把流量转回规则自己的监听地址：否则每个连接都会无限转发给自己，耗尽连接数。
// 监听地址可能是自动选择的，所以在解析出实际监听地址和目标地址后再比较。
func selfForward(target string, endpoint netip.AddrPort) error {
	if target == "" || endpoint.Port() == 0 {
		return nil
	}
	resolved, err := netip.ParseAddrPort(target)
	if err == nil && resolved.Addr().Unmap() == endpoint.Addr().Unmap() && resolved.Port() == endpoint.Port() {
		return fmt.Errorf("转发目标 %s 就是本规则的监听地址，会形成转发回环，请改为实际服务的地址", target)
	}
	return nil
}

func (m *Manager) target(ctx context.Context, rule Rule) (string, error) {
	if rule.BindOnly {
		return "", nil
	}
	host, port, _ := net.SplitHostPort(rule.Target)
	portNumber, _ := strconv.ParseUint(port, 10, 16)
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return "", fmt.Errorf("解析转发目标: %w", err)
	}
	var chosen netip.Addr
	for _, ip := range addrs {
		ip = ip.Unmap()
		if rule.Protocol == "tcp" && ip == m.admin().Addr().Unmap() && uint16(portNumber) == m.admin().Port() {
			return "", errors.New("转发目标不能指向管理界面")
		}
		if ip.IsValid() && !ip.IsUnspecified() && (!chosen.IsValid() || ip.Is4() && !chosen.Is4()) {
			chosen = ip
		}
	}
	if !chosen.IsValid() {
		return "", errors.New("转发目标没有可用地址")
	}
	return netip.AddrPortFrom(chosen, uint16(portNumber)).String(), nil
}

type observation struct {
	local, observer, keepalive, failure string
	mapped                              netip.AddrPort
	checked                             time.Time
	reason                              string
}

type publication struct {
	endpoint               netip.AddrPort
	ctx                    context.Context
	cancel                 context.CancelFunc
	done                   chan struct{}
	delivered              publish.Update
	mappedWebhookStarted   bool
	verifiedWebhookStarted bool
	// recheck 记录回读校验通过的投递，供之后定期回读，发现被覆盖时重新发送。
	recheck struct {
		sync.Mutex
		update  *publish.Update
		at      time.Time
		running bool
	}
}

// confirmed 记下回读校验已通过的投递。
func (p *publication) confirmed(update publish.Update) {
	p.recheck.Lock()
	p.recheck.update, p.recheck.at = &update, time.Now()
	p.recheck.Unlock()
}

func (m *Manager) launch(parent context.Context, e *entry, endpoint netip.AddrPort) (*running, error) {
	rule := m.resolved(e.rule())
	ctx, cancel := context.WithCancel(parent)
	r := &running{cancel: cancel, release: func() {}}
	success := false
	defer func() {
		if success {
			return
		}
		if r.mapper != nil {
			_ = r.stop()
		} else {
			cancel()
			r.release()
		}
	}()
	target, err := m.target(ctx, rule)
	if err != nil {
		return nil, err
	}
	if err := selfForward(target, endpoint); err != nil {
		return nil, err
	}
	if endpoint.Port() != 0 {
		r.release, err = m.claim(rule.Protocol, endpoint)
		if err != nil {
			r.release = func() {}
			return nil, err
		}
		if rule.Mode == "stun" && rule.Protocol == "tcp" && !rule.BindOnly {
			probe, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", endpoint.String())
			if err != nil {
				return nil, fmt.Errorf("检查监听端口: %w", err)
			}
			_ = probe.Close()
		}
	}
	ready := make(chan struct{})
	var current *publication
	report := func(ctx context.Context, o observation) {
		select {
		case <-ctx.Done():
			return
		case <-ready:
		}
		if current != nil && current.endpoint != o.mapped {
			m.record(ctx, e, "info", "mapping", "映射发生变化，取消上一映射的待完成验证或投递")
			current.cancel()
			current = nil
		}
		if e.republish.Swap(false) && current != nil {
			m.record(ctx, e, "info", "webhook", "Webhook 配置已更新，按新配置重新发送当前映射")
			current.cancel()
			current = nil
		}
		canVerify := m.observe(ctx, e, o)
		// 名称、脚本和 Webhook 可热更新，每次都读当前配置，不用启动时捕获的 rule。
		live := m.resolved(e.rule())
		if live.Script != "" && publish.PublicEndpoint(o.mapped) && e.script.changed(o.mapped) {
			mapped, local := o.mapped, o.local
			r.jobs.Go(func() { m.runRuleScript(ctx, e, live, mapped, local) })
		}
		canPublishMapped := live.WebhookTrigger == "mapped" && publish.PublicEndpoint(o.mapped)
		if (!canVerify && !canPublishMapped) || ctx.Err() != nil {
			return
		}
		if current == nil {
			scope, stop := context.WithCancel(ctx)
			current = &publication{endpoint: o.mapped, ctx: scope, cancel: stop}
		}
		job := current
		if canPublishMapped && !job.mappedWebhookStarted {
			job.mappedWebhookStarted = true
			r.jobs.Go(func() {
				update := publish.ObservedMapping(live.Protocol, o.mapped, o.checked)
				if m.deliverWebhook(job.ctx, e, update, nil) {
					job.confirmed(update)
				}
			})
		}
		m.maybeRecheck(e, job, r.jobs.Go)
		if !canVerify {
			return
		}
		if current.done != nil {
			select {
			case <-current.done:
			default:
				return
			}
		}
		job.done = make(chan struct{})
		r.jobs.Go(func() {
			defer close(job.done)
			m.verify(job.ctx, e, job, r.jobs.Go)
		})
	}
	// 每个新连接都会报告一次；全局日志对同类消息本就一分钟只记一次，
	// 这里先在规则内节流，免得高频短连接为此争抢所有规则共用的日志锁。
	var activityMu sync.Mutex
	lastActivity := map[string]time.Time{}
	activity := func(message string) {
		if strings.HasPrefix(message, "UDP session from ") {
			message = "UDP 转发会话已建立"
		}
		now := time.Now()
		activityMu.Lock()
		if last, ok := lastActivity[message]; ok && now.Sub(last) < time.Minute {
			activityMu.Unlock()
			return
		}
		if len(lastActivity) > 64 {
			clear(lastActivity)
		}
		lastActivity[message] = now
		activityMu.Unlock()
		level := "info"
		if strings.Contains(message, "失败") || strings.HasPrefix(message, "UDP target ") {
			level = "error"
		}
		m.record(ctx, e, level, "forwarding", message)
	}
	probeStarted := func(reason string) {
		select {
		case <-ctx.Done():
			return
		case <-ready:
		}
		m.record(ctx, e, "info", "probe", "开始"+probeLabel(reason)+"，协议 "+strings.ToUpper(rule.Protocol))
	}
	probeAttempt := func(server string, attempt int, err error) {
		switch {
		case err != nil:
			m.record(ctx, e, "warn", "probe", "STUN 节点 "+server+" 检测失败："+err.Error())
		case attempt > 1:
			m.record(ctx, e, "warn", "probe", fmt.Sprintf("STUN 节点 %s 未及时响应，发送第 %d 次请求", server, attempt))
		default:
			m.record(ctx, e, "info", "probe", "开始尝试 STUN 节点 "+server)
		}
	}
	interval := time.Duration(rule.Interval) * time.Second
	servers := rule.STUNServers
	if rule.Mode == "stun" && len(servers) == 0 {
		servers = m.defaultServers(rule.Protocol)
	}
	if rule.Protocol == "tcp" {
		keeper := rule.KeepaliveURL
		if keeper == "" {
			keeper = tcpmap.DefaultKeepalive
		}
		r.mapper, err = tcpmap.Start(ctx, tcpmap.Config{Listen: endpoint.String(), Target: target, Servers: servers,
			Keepalive: keeper, Interval: interval, CertFile: rule.TLSCert, KeyFile: rule.TLSKey,
			BindOnly: rule.BindOnly, ForwardOnly: rule.Mode == "forward", DualStack: rule.IPVersion == DualStack, Activity: activity,
			ProbeStarted: probeStarted, ProbeAttempt: probeAttempt, Traffic: e.traffic,
			MaxConns: rule.maxConnections()},
			func(ctx context.Context, s tcpmap.Report) {
				keepalive := ""
				if rule.Mode == "stun" {
					keepalive = "保活失败"
					if s.Keepalive {
						keepalive = "保活正常"
					}
				}
				report(ctx, observation{s.Local, s.Observer, keepalive, s.Error, s.Mapped, s.Checked, s.Reason})
			})
	} else {
		verifyKey := ""
		if rule.VerifyURL != "" && !rule.VerifyDisabled && len(m.opts.VerifyKey) >= 32 {
			verifyKey = m.opts.VerifyKey
		}
		r.mapper, err = udpmap.Start(ctx, udpmap.Config{Listen: endpoint.String(), Target: target, Servers: servers,
			Interval: interval, VerifyKey: verifyKey, ForwardOnly: rule.Mode == "forward", DualStack: rule.IPVersion == DualStack,
			BindOnly: rule.BindOnly, Activity: activity,
			ProbeStarted: probeStarted, ProbeAttempt: probeAttempt, Traffic: e.traffic,
			MaxPeers: rule.maxConnections()},
			func(ctx context.Context, s udpmap.Report) {
				keepalive := ""
				if s.Mapped.IsValid() {
					keepalive = "同端口 STUN 保活"
				}
				report(ctx, observation{s.Local, s.Observer, keepalive, s.Error, s.Mapped, s.Checked, s.Reason})
			})
	}
	if err != nil {
		r.mapper = nil
		return nil, err
	}
	local := netip.MustParseAddrPort(r.Addr().String())
	if endpoint.Port() == 0 {
		release, err := m.claim(rule.Protocol, local)
		if err != nil {
			return nil, err
		}
		r.release = release
	}
	if rule.FirewallAuto {
		r.allow, err = firewall.Open(ctx, local, rule.Protocol, rule.ID)
		if err != nil {
			return nil, fmt.Errorf("配置防火墙: %w", err)
		}
		m.record(ctx, e, "success", "lifecycle", "已添加本规则的防火墙放行")
	}
	if rule.NATPMPGateway != "" {
		var online bool
		r.lease, err = natpmp.Start(ctx, local.Addr(), netip.MustParseAddr(rule.NATPMPGateway), rule.Protocol, local.Port(), func(err error) {
			changed := false
			gateway := "NAT-PMP 已映射"
			level := "success"
			if err != nil {
				gateway, level = "NAT-PMP 失败："+err.Error(), "error"
			}
			var statusChanged bool
			m.update(ctx, e, func(s *Status) {
				statusChanged = s.Gateway != gateway
				s.Gateway = gateway
				changed = online != (err == nil)
				online = err == nil
			})
			if statusChanged {
				m.record(ctx, e, level, "gateway", gateway)
			}
			if changed {
				r.Check()
			}
		})
		if err != nil {
			return nil, err
		}
	}
	if rule.UPnP {
		var gateway netip.Addr
		if rule.UPnPGateway != "" {
			gateway = netip.MustParseAddr(rule.UPnPGateway)
		}
		var online bool
		options := upnp.Options{Source: local.Addr(), Gateway: gateway, Protocol: rule.Protocol,
			Port: local.Port(), Description: "StarPanel " + rule.Name}
		destination := local.String()
		if rule.BindOnly {
			// 只打洞不转发：路由器把外部端口直接转给目标服务（Lucky 的「自定义 UPnP 内部端口」）。
			options.Internal = netip.MustParseAddrPort(rule.Target)
			destination = rule.Target
		}
		r.upnp, err = upnp.Start(ctx, options, func(report upnp.Report) {
			err := report.Err
			text, level, state := fmt.Sprintf("UPnP 已映射外部端口 %d → %s", local.Port(), destination), "success", "confirmed"
			switch {
			case err != nil:
				text, level, state = "UPnP 失败："+err.Error(), "error", "failed"
			case report.Unconfirmed:
				text, state = text+"（路由器不支持回读，未能确认）", "unconfirmed"
			default:
				text += "（路由器已确认）"
			}
			external := ""
			if report.ExternalIP.IsValid() {
				external = report.ExternalIP.String()
			}
			var statusChanged, changed bool
			m.update(ctx, e, func(s *Status) {
				statusChanged = s.UPnP != text || s.UPnPExternal != external
				s.UPnP, s.UPnPState, s.UPnPExternal, s.UPnPDoubleNAT = text, state, external, report.DoubleNAT()
				changed = online != (err == nil)
				online = err == nil
			})
			if statusChanged && report.DoubleNAT() {
				text += "；路由器外网地址 " + external + " 是内网地址，上游还有一层 NAT，外部访问还依赖上游设备的映射"
			}
			if statusChanged {
				m.record(ctx, e, level, "gateway", text)
			}
			if changed {
				r.Check()
			}
		})
		if err != nil {
			return nil, err
		}
	}
	m.update(ctx, e, func(s *Status) { s.Local = local.String() })
	m.record(ctx, e, "success", "lifecycle", "本地监听已建立 "+local.String())
	close(ready)
	success = true
	return r, nil
}

func (m *Manager) defaultServers(protocol string) []string {
	if m.opts.DefaultServers != nil {
		if servers := m.opts.DefaultServers(protocol); servers != nil {
			return servers
		}
	}
	defaults := stun.DefaultServers
	if protocol == "tcp" {
		defaults = tcpmap.DefaultServers
	}
	return strings.Split(defaults, ",")
}

func (m *Manager) observe(ctx context.Context, e *entry, o observation) bool {
	rule := e.rule()
	canVerify := rule.Mode == "stun" && rule.VerifyURL != "" && !rule.VerifyDisabled
	var previous string
	m.update(ctx, e, func(s *Status) {
		previous = s.Mapped
		s.Local, s.Observer, s.Keepalive, s.CheckedAt = o.local, o.observer, o.keepalive, o.checked
		s.Error = o.failure
		switch {
		case rule.Mode == "forward":
			s.Phase, s.Verification = "reachable", "本地监听正常"
		case !o.mapped.IsValid():
			s.Mapped, s.HTTPSURL, s.Webhook = "", "", ""
			s.Phase, s.Verification = "error", "未取得 STUN 映射"
		default:
			if s.Mapped != o.mapped.String() {
				s.Mapped, s.HTTPSURL, s.Webhook = o.mapped.String(), "", ""
				s.Phase = "observed"
			}
			if !canVerify {
				s.Verification = "未配置公网探针"
				if rule.VerifyDisabled {
					s.Verification = "公网验证已停用"
				}
			} else if s.Phase == "observed" {
				s.Verification = "正在从公网验证"
			}
		}
	})
	label := probeLabel(o.reason)
	switch {
	case rule.Mode == "forward":
		m.record(ctx, e, "success", "probe", label+"正常，本地监听 "+o.local)
	case !o.mapped.IsValid():
		if previous != "" {
			m.record(ctx, e, "warn", "mapping", "公网映射丢失，上一映射 "+previous)
		}
		m.record(ctx, e, "error", "probe", label+"失败："+o.failure)
	default:
		if previous != o.mapped.String() {
			message := "获取公网映射 " + o.mapped.String()
			if previous != "" {
				message = "公网映射从 " + previous + " 更新为 " + o.mapped.String()
			}
			m.record(ctx, e, "success", "mapping", message)
		}
		message := label + "正常，STUN " + o.observer + " 返回 " + o.mapped.String()
		level := "success"
		if o.failure != "" {
			message, level = label+"获得公网映射，但保活异常："+o.failure, "warn"
		}
		m.record(ctx, e, level, "probe", message)
	}
	return canVerify && o.mapped.IsValid()
}

func probeLabel(reason string) string {
	switch reason {
	case "initial":
		return "启动检测"
	case "periodic":
		return "定时检测"
	case "retry":
		return "失败后快速重试"
	default:
		return "按需检测"
	}
}

func (m *Manager) verify(ctx context.Context, e *entry, job *publication, startDelivery func(func())) {
	rule := m.resolved(e.rule())
	m.record(ctx, e, "info", "verification", "开始公网验证 "+job.endpoint.String())
	verified, err := m.verifyEndpoint(ctx, rule, m.opts.VerifyKey, job.endpoint)
	if err != nil {
		job.delivered = publish.Update{}
		next := "公网验证失败：" + err.Error()
		m.update(ctx, e, func(s *Status) {
			s.Phase, s.Verification, s.HTTPSURL = "error", next, ""
			if rule.WebhookMethod == "" {
				s.Webhook = ""
			}
		})
		m.record(ctx, e, "error", "verification", next)
		return
	}
	verification := strings.ToUpper(rule.Protocol) + " 公网探测通过"
	if verified.URL != "" {
		verification = "公网 HTTPS 证书和响应正常"
	}
	m.update(ctx, e, func(s *Status) {
		s.Phase, s.Verification, s.HTTPSURL = "reachable", verification, verified.URL
	})
	m.record(ctx, e, "success", "verification", verification)
	if rule.WebhookURL == "" || rule.WebhookTrigger == "mapped" || ctx.Err() != nil {
		return
	}
	if rule.WebhookMethod != "" {
		if !job.verifiedWebhookStarted {
			job.verifiedWebhookStarted = true
			startDelivery(func() {
				if m.deliverWebhook(ctx, e, verified, nil) {
					job.confirmed(verified)
				}
			})
		}
		return
	}
	delivered := &job.delivered
	if delivered.Event != verified.Event || delivered.Address != verified.Address ||
		delivered.Port != verified.Port || delivered.URL != verified.URL {
		m.deliverWebhook(ctx, e, verified, delivered)
	}
}

// deliverWebhook 投递一次地址更新。配置了回读地址时，投递成功后再回读确认接收方已生效，
// 回读仍是旧内容就重新投递，最多 webhookCheckRounds 轮。返回 true 表示回读校验已通过。
func (m *Manager) deliverWebhook(ctx context.Context, e *entry, update publish.Update, delivered *publish.Update) bool {
	if ctx.Err() != nil {
		return false
	}
	rule := m.resolved(e.rule())
	update.RuleID, update.RuleName = rule.ID, rule.Name
	m.update(ctx, e, func(s *Status) { s.Webhook, s.WebhookState = "正在发送 Webhook", "sending" })
	observe := func(attempt publish.WebhookAttempt) {
		level, message := describeWebhookAttempt(attempt)
		m.record(ctx, e, level, "webhook", message)
		if attempt.Stage == "retry" || attempt.Stage == "start" {
			m.update(ctx, e, func(s *Status) { s.Webhook = message })
		}
	}
	custom := rule.customWebhook()
	checking := rule.WebhookMethod != "" && custom.CheckURL != ""
	var err error
	checked := false
	for round := 1; ; round++ {
		if rule.WebhookMethod == "" {
			if m.sendUpdate == nil {
				_, err = publish.DeliverUpdate(ctx, rule.WebhookURL, m.opts.WebhookToken, update, observe)
			} else {
				err = m.sendUpdate(ctx, rule.WebhookURL, m.opts.WebhookToken, update)
			}
		} else {
			if m.sendWebhook == nil {
				_, err = publish.DeliverWebhook(ctx, custom, update, observe)
			} else {
				err = m.sendWebhook(ctx, custom, update)
			}
		}
		if err != nil || !checking {
			break
		}
		m.update(ctx, e, func(s *Status) {
			s.Webhook, s.WebhookState = "Webhook 已发送，正在回读确认接收方已生效", "checking"
		})
		m.record(ctx, e, "info", "webhook", "Webhook 已发送，开始回读校验")
		err = m.readback(ctx, e, custom, update, webhookCheckDelays)
		if err == nil {
			checked = true
			break
		}
		if ctx.Err() != nil {
			return false
		}
		if round == webhookCheckRounds {
			err = fmt.Errorf("回读校验未通过（已发送 %d 轮）：%w", round, err)
			break
		}
		m.record(ctx, e, "warn", "webhook", fmt.Sprintf("回读仍不是当前地址，重新发送 Webhook（第 %d/%d 轮）", round+1, webhookCheckRounds))
		m.update(ctx, e, func(s *Status) { s.WebhookState = "sending" })
	}
	if ctx.Err() != nil && err != nil {
		return false
	}
	message, level := "Webhook 已发送", "success"
	if checked {
		message = "Webhook 已发送，回读确认接收方已生效"
	}
	if err != nil {
		message, level = "Webhook 发送失败："+err.Error(), "error"
	} else if delivered != nil {
		*delivered = update
	}
	now := time.Now().UTC()
	address := net.JoinHostPort(update.Address, strconv.Itoa(int(update.Port)))
	m.update(ctx, e, func(s *Status) {
		s.Webhook = message
		if err != nil {
			s.WebhookState, s.WebhookError, s.WebhookErrorAt = "failed", err.Error(), now
			return
		}
		s.WebhookState, s.WebhookSent, s.WebhookSentAt = "ok", address, now
		if checked {
			s.WebhookChecked, s.WebhookCheckedAt = address, now
		}
	})
	m.record(ctx, e, level, "webhook", message)
	if err != nil && rule.WebhookMethod == "" {
		m.record(ctx, e, "warn", "webhook", "下次公网验证通过后将重试 Webhook")
	}
	return checked
}

const (
	// webhookCheckRounds 是回读不一致时最多投递的轮数（含第一次）。
	webhookCheckRounds = 3
	// webhookRecheckInterval 是回读通过后再次回读的间隔，用来发现接收方的数据被别的写入覆盖。
	webhookRecheckInterval = 10 * time.Minute
)

// 每轮投递后的回读时间点（相对上一次回读）。接收方常用最终一致的存储（如 Cloudflare KV
// 写入后最多约 60 秒全球可见，读取再叠加边缘缓存），所以前几次失败不算数，累计约 2 分钟才判定不一致。
var (
	webhookCheckDelays   = []time.Duration{2 * time.Second, 5 * time.Second, 10 * time.Second, 20 * time.Second, 30 * time.Second, 60 * time.Second}
	webhookRecheckDelays = []time.Duration{0, 10 * time.Second, 30 * time.Second, 60 * time.Second}
)

// readback 按 delays 反复回读，直到接收方返回期望内容或次数用完；返回最后一次的错误。
func (m *Manager) readback(ctx context.Context, e *entry, webhook publish.Webhook, update publish.Update, delays []time.Duration) error {
	check := m.checkWebhook
	if check == nil {
		check = publish.CheckWebhook
	}
	var last error
	for i, delay := range delays {
		if delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
		result, err := check(ctx, webhook, update)
		if err == nil {
			m.record(ctx, e, "success", "webhook", fmt.Sprintf("回读校验通过（第 %d 次，%d ms）：接收方已包含 %s", i+1, result.ElapsedMS, result.Expected))
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		last = err
		if i == len(delays)-1 {
			break
		}
		m.record(ctx, e, "info", "webhook", fmt.Sprintf("回读第 %d 次未通过：%s；%s 后再试", i+1, err.Error(), delays[i+1]))
	}
	return last
}

// maybeRecheck 在回读通过一段时间后再回读一次；内容被覆盖成别的地址时重新发送 Webhook。
func (m *Manager) maybeRecheck(e *entry, job *publication, start func(func())) {
	job.recheck.Lock()
	if job.recheck.update == nil || job.recheck.running || time.Since(job.recheck.at) < webhookRecheckInterval {
		job.recheck.Unlock()
		return
	}
	job.recheck.running = true
	update := *job.recheck.update
	job.recheck.Unlock()
	start(func() {
		ok := false
		defer func() {
			job.recheck.Lock()
			job.recheck.running, job.recheck.at = false, time.Now()
			if !ok && job.ctx.Err() == nil {
				job.recheck.update = nil // 重新投递失败：不再定期回读，等下一次映射或投递
			}
			job.recheck.Unlock()
		}()
		rule := m.resolved(e.rule())
		webhook := rule.customWebhook()
		if rule.WebhookMethod == "" || webhook.CheckURL == "" {
			return
		}
		check := m.checkWebhook
		if check == nil {
			check = publish.CheckWebhook
		}
		if _, err := check(job.ctx, webhook, update); err == nil {
			ok = true
			now := time.Now().UTC()
			m.update(job.ctx, e, func(s *Status) { s.WebhookCheckedAt = now })
			return
		}
		if job.ctx.Err() != nil {
			return
		}
		// 单次不一致可能只是缓存抖动，按回读节奏再确认几次才重新投递。
		if err := m.readback(job.ctx, e, webhook, update, webhookRecheckDelays[1:]); err == nil {
			ok = true
			now := time.Now().UTC()
			m.update(job.ctx, e, func(s *Status) { s.WebhookCheckedAt = now })
			return
		} else if job.ctx.Err() != nil {
			return
		} else {
			m.record(job.ctx, e, "warn", "webhook", "定期回读发现接收方已不是当前地址（"+err.Error()+"），重新发送 Webhook")
		}
		ok = m.deliverWebhook(job.ctx, e, update, nil)
	})
}

func verifyEndpoint(ctx context.Context, rule Rule, key string, mapped netip.AddrPort) (publish.Update, error) {
	if rule.PublicHost != "" {
		return publish.VerifyMapping(ctx, rule.VerifyURL, key, rule.PublicHost, mapped)
	}
	return publish.VerifyReachability(ctx, rule.VerifyURL, key, rule.Protocol, mapped)
}
