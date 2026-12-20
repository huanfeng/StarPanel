package udpmap

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"starpanel/internal/stun"
	"starpanel/internal/tcpmap"
	"starpanel/internal/traffic"
)

const (
	maxPacketSize = 65535
	defaultPeers  = 1024
	peerIdle      = 90 * time.Second
)

type Config struct {
	Listen      string
	Target      string
	Servers     []string
	Interval    time.Duration
	VerifyKey   string
	BindOnly    bool
	ForwardOnly bool
	// DualStack 让转发监听 [::] 时同时接收 IPv4（仅 ForwardOnly）。
	DualStack    bool
	Activity     func(string)
	ProbeStarted func(reason string)
	ProbeAttempt func(server string, attempt int, err error)
	// Traffic 可选，统计转发的流量与会话数。
	Traffic *traffic.Counters
	// MaxPeers 为同时转发的 UDP 会话上限，0 表示 1024。
	MaxPeers int
}

type Report struct {
	Local    string         `json:"local_endpoint"`
	Mapped   netip.AddrPort `json:"mapped_endpoint,omitzero"`
	Observer string         `json:"stun_server,omitempty"`
	Error    string         `json:"error,omitempty"`
	Checked  time.Time      `json:"checked_at"`
	Reason   string         `json:"-"`
}

type binding struct {
	remote  netip.AddrPort
	reply   chan netip.AddrPort
	expires time.Time
}

type peer struct {
	upstream *net.UDPConn
	lastSeen time.Time
	closed   func()
	// deadline 是上次设置的写超时，只由接收协程读写；每个包都设置会给运行时定时器带来不必要的开销。
	deadline time.Time
}

const (
	// 转发套接字缓冲区：系统默认值（Linux 约 200 KB）在突发流量下容易丢包。内核会按上限截断。
	listenBuffer   = 4 << 20
	upstreamBuffer = 1 << 20
	stunCookie     = 0x2112a442
)

type Mapper struct {
	conn    *net.UDPConn
	target  *net.UDPAddr
	cancel  context.CancelFunc
	done    <-chan struct{}
	workers sync.WaitGroup
	checks  chan struct{}
	servers atomic.Pointer[[]string]
	traffic *traffic.Counters
	limit   int
	warned  time.Time // 受 mu 保护：上次提示会话已满的时间

	mu       sync.Mutex
	bindings map[[12]byte]binding
	peers    map[netip.AddrPort]*peer
}

func Start(parent context.Context, cfg Config, report func(context.Context, Report)) (*Mapper, error) {
	addr, err := netip.ParseAddrPort(cfg.Listen)
	// STUN 映射需要具体的本机 IPv4；纯转发还可以监听 IPv6 或所有地址。
	if err != nil || (!cfg.ForwardOnly && (!addr.Addr().Is4() || addr.Addr().IsUnspecified())) {
		return nil, errors.New("UDP mapping listener requires a specific local IPv4 address and port")
	}
	if cfg.Interval <= 0 {
		return nil, errors.New("UDP mapping requires one to eight STUN servers and a positive interval")
	}
	for _, server := range cfg.Servers {
		host, port, splitErr := net.SplitHostPort(server)
		number, portErr := strconv.ParseUint(port, 10, 16)
		if splitErr != nil || host == "" || portErr != nil || number == 0 {
			return nil, fmt.Errorf("invalid UDP STUN server %q", server)
		}
	}
	if cfg.VerifyKey != "" && len(cfg.VerifyKey) < 32 {
		return nil, errors.New("UDP verification key must contain at least 32 bytes")
	}
	if cfg.BindOnly && cfg.ForwardOnly {
		return nil, errors.New("UDP bind-only mode requires STUN observation")
	}
	var target *net.UDPAddr
	if !cfg.BindOnly {
		target, err = net.ResolveUDPAddr("udp", cfg.Target)
		if err != nil || target.Port == 0 || target.IP == nil || target.IP.IsUnspecified() {
			return nil, errors.New("UDP target must be a concrete host and nonzero port")
		}
	}
	conn, err := net.ListenUDP(tcpmap.ListenNetwork("udp", cfg.Listen, cfg.DualStack && cfg.ForwardOnly), net.UDPAddrFromAddrPort(addr))
	if err != nil {
		return nil, fmt.Errorf("UDP mapping listener: %w", err)
	}
	_ = conn.SetReadBuffer(listenBuffer)
	_ = conn.SetWriteBuffer(listenBuffer)
	local := conn.LocalAddr().(*net.UDPAddr)
	if target != nil && target.Port == local.Port && target.IP.Equal(local.IP) {
		_ = conn.Close()
		return nil, errors.New("UDP forward target is the mapping listener")
	}
	ctx, cancel := context.WithCancel(parent)
	m := &Mapper{
		conn: conn, target: target, cancel: cancel, done: ctx.Done(), traffic: cfg.Traffic, limit: cfg.MaxPeers,
		checks:   make(chan struct{}, 1),
		bindings: make(map[[12]byte]binding), peers: make(map[netip.AddrPort]*peer),
	}
	if m.limit <= 0 {
		m.limit = defaultPeers
	}
	servers := slices.Clone(cfg.Servers)
	m.servers.Store(&servers)
	m.workers.Go(func() { m.receive(ctx, cfg) })
	m.workers.Go(func() { m.maintain(ctx, cfg, report) })
	if target != nil {
		m.workers.Go(func() { m.expirePeers(ctx) })
	}
	return m, nil
}

func (m *Mapper) Addr() net.Addr { return m.conn.LocalAddr() }

func (m *Mapper) Done() <-chan struct{} { return m.done }

func (m *Mapper) Check() {
	select {
	case m.checks <- struct{}{}:
	default:
	}
}

// SetServers triggers a new observation on the existing forwarding socket.
// The caller supplies a validated list.
func (m *Mapper) SetServers(servers []string) {
	if !slices.Equal(servers, *m.servers.Load()) {
		next := slices.Clone(servers)
		m.servers.Store(&next)
		m.Check()
	}
}

func (m *Mapper) Close() {
	m.cancel()
	m.workers.Wait()
}

func (m *Mapper) receive(ctx context.Context, cfg Config) {
	key := []byte(cfg.VerifyKey)
	stop := context.AfterFunc(ctx, func() { _ = m.conn.Close() })
	defer stop()
	defer m.conn.Close()
	defer m.cancel()
	var buffer [maxPacketSize]byte
	for ctx.Err() == nil {
		n, from, err := m.conn.ReadFromUDPAddrPort(buffer[:])
		if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) {
			continue
		}
		if err != nil {
			return
		}
		packet := buffer[:n]
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		if m.receiveBinding(from, packet) {
			continue
		}
		if len(key) > 0 && validProbeRequest(key, packet, time.Now()) {
			_, _ = m.conn.WriteToUDPAddrPort(probeResponse(key, packet), from)
			continue
		}
		if m.target != nil {
			m.forwardPacket(ctx, from, packet, cfg.Activity)
		}
	}
}

func (m *Mapper) receiveBinding(from netip.AddrPort, packet []byte) bool {
	// 先看 STUN 魔数，普通转发数据不必为此加锁。
	if len(packet) < 20 || packet[0]&0xc0 != 0 || binary.BigEndian.Uint32(packet[4:8]) != stunCookie {
		return false
	}
	transaction := [12]byte(packet[8:20])
	m.mu.Lock()
	query, found := m.bindings[transaction]
	m.mu.Unlock()
	if !found || query.remote != from {
		return false
	}
	mapped, ok := stun.ReadBindingResponse(packet, transaction)
	if !ok {
		return false
	}
	select {
	case query.reply <- mapped:
	default:
	}
	return true
}

func (m *Mapper) maintain(ctx context.Context, cfg Config, report func(context.Context, Report)) {
	timer := time.NewTimer(cfg.Interval)
	defer timer.Stop()
	reason := "initial"
	failures := 0
	for ctx.Err() == nil {
		result := Report{Local: m.Addr().String(), Reason: reason}
		if cfg.ProbeStarted != nil {
			cfg.ProbeStarted(reason)
		}
		servers := m.servers.Load()
		if !cfg.ForwardOnly {
			mapped, observer, err := m.observe(ctx, servers, cfg.ProbeAttempt)
			result.Mapped, result.Observer = mapped, observer
			if err != nil {
				result.Error = err.Error()
			}
		}
		if ctx.Err() != nil {
			return
		}
		result.Checked = time.Now().UTC()
		if report != nil && servers == m.servers.Load() {
			report(ctx, result)
		}
		var wait time.Duration
		wait, failures = tcpmap.NextWait(cfg.Interval, failures, result.Error != "" || (!cfg.ForwardOnly && !result.Mapped.IsValid()))
		timer.Reset(wait)
		select {
		case <-ctx.Done():
		case <-timer.C:
			reason = "periodic"
			if failures > 0 {
				reason = "retry"
			}
		case <-m.checks:
			reason = "requested"
		}
	}
}

type observation struct {
	mapped netip.AddrPort
	err    error
}

func (m *Mapper) observe(parent context.Context, servers *[]string, attempt func(string, int, error)) (netip.AddrPort, string, error) {
	if len(*servers) == 0 {
		return netip.AddrPort{}, "", errors.New("未启用 UDP STUN 服务器")
	}
	// Keep recent transaction IDs briefly so delayed or duplicate STUN
	// responses do not end up at the forwarding target.
	m.mu.Lock()
	now := time.Now()
	for transaction, query := range m.bindings {
		if !now.Before(query.expires) {
			delete(m.bindings, transaction)
		}
	}
	m.mu.Unlock()
	var failures []error
	for batch := range slices.Chunk(*servers, 8) {
		if err := parent.Err(); err != nil {
			return netip.AddrPort{}, "", err
		}
		if servers != m.servers.Load() {
			return netip.AddrPort{}, "", context.Canceled
		}
		mapped, observer, err := m.observeBatch(parent, batch, attempt)
		if err == nil {
			return mapped, observer, nil
		}
		failures = append(failures, err)
	}
	return netip.AddrPort{}, "", fmt.Errorf("UDP STUN: %w", errors.Join(failures...))
}

func (m *Mapper) observeBatch(parent context.Context, servers []string, attempt func(string, int, error)) (netip.AddrPort, string, error) {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	results := make([]chan observation, len(servers))
	var checks sync.WaitGroup
	defer checks.Wait()
	defer cancel()
	for i, server := range servers {
		results[i] = make(chan observation, 1)
		checks.Go(func() {
			mapped, err := m.observeServer(ctx, server, attempt)
			results[i] <- observation{mapped: mapped, err: err}
		})
	}
	var failures []error
	// Read in priority order even when a lower-priority server responds first.
	for i, completed := range results {
		result := <-completed
		if result.err == nil {
			return result.mapped, servers[i], nil
		}
		if attempt != nil {
			attempt(servers[i], 0, result.err)
		}
		failures = append(failures, fmt.Errorf("%s: %w", servers[i], result.err))
	}
	return netip.AddrPort{}, "", errors.Join(failures...)
}

func (m *Mapper) observeServer(ctx context.Context, server string, attempt func(string, int, error)) (netip.AddrPort, error) {
	remote, err := stun.Resolve(ctx, "udp4", server)
	if err != nil {
		return netip.AddrPort{}, err
	}
	packet, transaction, err := stun.NewBindingRequest()
	if err != nil {
		return netip.AddrPort{}, err
	}
	query := binding{remote: remote, reply: make(chan netip.AddrPort, 1), expires: time.Now().Add(5 * time.Second)}
	m.mu.Lock()
	m.bindings[transaction] = query
	m.mu.Unlock()
	for i, wait := range []time.Duration{350 * time.Millisecond, 750 * time.Millisecond, 1300 * time.Millisecond} {
		if err := ctx.Err(); err != nil {
			return netip.AddrPort{}, err
		}
		if attempt != nil {
			attempt(server, i+1, nil)
		}
		if _, err = m.conn.WriteToUDPAddrPort(packet, remote); err != nil {
			return netip.AddrPort{}, err
		}
		timer := time.NewTimer(wait)
		select {
		case result := <-query.reply:
			timer.Stop()
			return result, nil
		case <-ctx.Done():
			timer.Stop()
			return netip.AddrPort{}, ctx.Err()
		case <-timer.C:
		}
	}
	return netip.AddrPort{}, errors.New("binding response timed out")
}

func (m *Mapper) forwardPacket(ctx context.Context, from netip.AddrPort, packet []byte, activity func(string)) {
	m.mu.Lock()
	if ctx.Err() != nil {
		m.mu.Unlock()
		return
	}
	session := m.peers[from]
	newSession := session == nil
	if session == nil {
		if len(m.peers) >= m.limit {
			warn := time.Since(m.warned) >= time.Minute
			if warn {
				m.warned = time.Now()
			}
			m.mu.Unlock()
			if warn && activity != nil {
				activity(fmt.Sprintf("UDP 会话已达上限 %d，新会话被丢弃", m.limit))
			}
			return
		}
		upstream, err := net.DialUDP("udp", nil, m.target)
		if err != nil {
			m.mu.Unlock()
			if activity != nil {
				activity("UDP target connection: " + err.Error())
			}
			return
		}
		_ = upstream.SetReadBuffer(upstreamBuffer)
		_ = upstream.SetWriteBuffer(upstreamBuffer)
		session = &peer{upstream: upstream, closed: m.traffic.Open()}
		m.peers[from] = session
		m.workers.Go(func() { m.relayBack(from, session) })
	}
	now := time.Now()
	session.lastSeen = now
	m.mu.Unlock()
	if newSession && activity != nil {
		activity("UDP session from " + from.String())
	}
	// 写超时防止目标异常时阻塞整个接收循环；每 250 毫秒最多续一次，保证剩余时间不少于 750 毫秒。
	if now.Add(750 * time.Millisecond).After(session.deadline) {
		session.deadline = now.Add(time.Second)
		_ = session.upstream.SetWriteDeadline(session.deadline)
	}
	if n, err := session.upstream.Write(packet); err == nil {
		m.traffic.AddIn(n)
	} else {
		m.closePeer(from, session)
		if activity != nil {
			activity("UDP target forwarding: " + err.Error())
		}
	}
}

func (m *Mapper) relayBack(from netip.AddrPort, session *peer) {
	defer m.closePeer(from, session)
	var buffer [maxPacketSize]byte
	for {
		n, err := session.upstream.Read(buffer[:])
		if err != nil {
			return
		}
		if _, err = m.conn.WriteToUDPAddrPort(buffer[:n], from); err != nil {
			return
		}
		m.traffic.AddOut(n)
	}
}

func (m *Mapper) closePeer(from netip.AddrPort, session *peer) {
	m.mu.Lock()
	if m.peers[from] == session {
		delete(m.peers, from)
	}
	m.mu.Unlock()
	_ = session.upstream.Close()
	session.closed()
}

func (m *Mapper) expirePeers(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			m.mu.Lock()
			for remote, session := range m.peers {
				_ = session.upstream.Close()
				delete(m.peers, remote)
			}
			m.mu.Unlock()
			return
		case now := <-ticker.C:
			m.mu.Lock()
			for remote, session := range m.peers {
				if now.Sub(session.lastSeen) >= peerIdle {
					_ = session.upstream.Close()
					delete(m.peers, remote)
				}
			}
			m.mu.Unlock()
		}
	}
}
