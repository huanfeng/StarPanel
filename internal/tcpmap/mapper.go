package tcpmap

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"starpanel/internal/stun"
	"starpanel/internal/traffic"
)

const (
	// DefaultServers 是默认的 TCP STUN 列表，按顺序逐个尝试（每个 3 秒超时），所以国内节点放最前。
	// 支持 TCP 的 STUN 节点很少：国内实测只有 turn.cloud-rtc.com 可用（约 20ms），其余为境外稳定节点；
	// stun.relay.metered.ca 实测时好时坏，已移出默认。
	DefaultServers = "turn.cloud-rtc.com:80,turn.cloudflare.com:80,stun.nextcloud.com:443,global.turn.twilio.com:3478,stun.freeswitch.org:3478"
	// DefaultKeepalive 需支持 HTTP 持久连接且从国内访问稳定；实测 baidu 首包约 50ms，example.com 约 1.3s。
	DefaultKeepalive = "https://www.baidu.com/"
)

type Config struct {
	Listen      string
	Target      string
	Servers     []string
	Keepalive   string
	Interval    time.Duration
	CertFile    string
	KeyFile     string
	BindOnly    bool
	ForwardOnly bool
	// DualStack 让转发监听 [::] 时同时接收 IPv4（仅 ForwardOnly）。
	DualStack    bool
	Activity     func(string)
	ProbeStarted func(reason string)
	ProbeAttempt func(server string, attempt int, err error)
	// Traffic 可选，统计转发的流量与连接数。
	Traffic *traffic.Counters
	// MaxConns 为并发转发连接上限，0 表示 1024。
	MaxConns int
}

type Report struct {
	Local     string         `json:"local_endpoint"`
	Mapped    netip.AddrPort `json:"mapped_endpoint,omitzero"`
	Observer  string         `json:"stun_server,omitempty"`
	Keepalive bool           `json:"keepalive"`
	Error     string         `json:"error,omitempty"`
	Checked   time.Time      `json:"checked_at"`
	Reason    string         `json:"-"`
}

type Mapper struct {
	listener net.Listener
	local    net.Addr
	cancel   context.CancelFunc
	done     <-chan struct{}
	workers  sync.WaitGroup
	check    chan struct{}
	servers  atomic.Pointer[[]string]
}

// ListenNetwork 按监听地址选择 tcp4/tcp6（udp 同理）；双栈监听 [::] 时用不带后缀的网络，
// Go 会关闭 IPV6_V6ONLY，同一个套接字同时接收 IPv4（映射为 ::ffff:a.b.c.d）和 IPv6。
func ListenNetwork(base, listen string, dual bool) string {
	addr, err := netip.ParseAddrPort(listen)
	switch {
	case err != nil || addr.Addr().Is4():
		return base + "4"
	case dual:
		return base
	default:
		return base + "6"
	}
}

func Start(parent context.Context, cfg Config, report func(context.Context, Report)) (*Mapper, error) {
	var target *net.TCPAddr
	if !cfg.BindOnly {
		var err error
		target, err = net.ResolveTCPAddr("tcp", cfg.Target)
		if err != nil || target.Port == 0 || target.IP == nil || target.IP.IsUnspecified() {
			return nil, errors.New("TCP target must be a concrete host and nonzero port")
		}
	}
	keeperURL, err := url.Parse(cfg.Keepalive)
	if !cfg.ForwardOnly && (err != nil || (keeperURL.Scheme != "https" && keeperURL.Scheme != "http") ||
		keeperURL.Hostname() == "" || keeperURL.User != nil || keeperURL.Fragment != "") {
		return nil, errors.New("TCP keepalive requires an HTTP or HTTPS URL")
	}
	if cfg.Interval <= 0 {
		return nil, errors.New("TCP mapping requires a STUN server and positive keepalive interval")
	}
	for _, address := range cfg.Servers {
		_, port, err := net.SplitHostPort(address)
		value, portErr := strconv.ParseUint(port, 10, 16)
		if err != nil || portErr != nil || value == 0 {
			return nil, fmt.Errorf("invalid TCP STUN server %q", address)
		}
	}
	if (cfg.CertFile == "") != (cfg.KeyFile == "") {
		return nil, errors.New("TCP TLS termination requires both a certificate and a private key")
	}
	var tlsConfig *tls.Config
	if cfg.CertFile != "" {
		certificate, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("load TCP TLS certificate: %w", err)
		}
		tlsConfig = &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12}
	}

	var local net.Addr
	var listener net.Listener
	if cfg.BindOnly {
		addr, err := netip.ParseAddrPort(cfg.Listen)
		if err != nil || !addr.Addr().Is4() || addr.Addr().IsUnspecified() || addr.Port() == 0 {
			return nil, errors.New("TCP bind-only mapping requires a concrete IPv4 and nonzero port")
		}
		local = net.TCPAddrFromAddrPort(addr)
	} else {
		if cfg.ForwardOnly {
			listener, err = (&net.ListenConfig{}).Listen(parent, ListenNetwork("tcp", cfg.Listen, cfg.DualStack), cfg.Listen)
		} else {
			listener, err = listenShared(parent, cfg.Listen)
		}
		if err != nil {
			return nil, fmt.Errorf("TCP mapping listener: %w", err)
		}
		local = listener.Addr()
		if bound := local.(*net.TCPAddr); bound.Port == target.Port && bound.IP.Equal(target.IP) {
			_ = listener.Close()
			return nil, errors.New("TCP forward target is the mapping listener")
		}
	}
	if listener != nil && tlsConfig != nil {
		listener = tls.NewListener(listener, tlsConfig)
	}
	ctx, cancel := context.WithCancel(parent)
	mapper := &Mapper{listener: listener, local: local, cancel: cancel, done: ctx.Done(), check: make(chan struct{}, 1)}
	servers := slices.Clone(cfg.Servers)
	mapper.servers.Store(&servers)
	if listener != nil {
		mapper.workers.Go(func() { mapper.forward(ctx, target.String(), cfg.Activity, cfg.Traffic, cfg.MaxConns) })
	}
	mapper.workers.Go(func() { mapper.maintain(ctx, cfg, report) })
	return mapper, nil
}

func (m *Mapper) Addr() net.Addr { return m.local }

func (m *Mapper) Done() <-chan struct{} { return m.done }

func (m *Mapper) Check() {
	select {
	case m.check <- struct{}{}:
	default:
	}
}

// SetServers triggers a new observation while keeping the listening port and
// existing forwarded connections open. The caller supplies a validated list.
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

func (m *Mapper) maintain(ctx context.Context, cfg Config, report func(context.Context, Report)) {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			return dialShared(ctx, m.local, address)
		},
		TLSHandshakeTimeout: 4 * time.Second,
		MaxConnsPerHost:     1,
		IdleConnTimeout:     2 * cfg.Interval,
	}
	defer transport.CloseIdleConnections()
	keeper := &http.Client{
		Transport: transport, Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	timer := time.NewTimer(cfg.Interval)
	defer timer.Stop()
	reason := "initial"
	failures := 0
	for ctx.Err() == nil {
		result := Report{Local: m.local.String(), Reason: reason}
		if cfg.ProbeStarted != nil {
			cfg.ProbeStarted(reason)
		}
		servers := m.servers.Load()
		if !cfg.ForwardOnly && len(*servers) == 0 {
			result.Error = "未启用 TCP STUN 服务器"
		} else if !cfg.ForwardOnly {
			keeperErr := refreshKeeper(ctx, keeper, cfg.Keepalive)
			result.Keepalive = keeperErr == nil
			mapped, observer, probeErr := m.observe(ctx, servers, cfg.ProbeAttempt)
			result.Mapped, result.Observer = mapped, observer
			if keeperErr != nil {
				keeperErr = fmt.Errorf("TCP keepalive: %w", keeperErr)
			}
			if err := errors.Join(keeperErr, probeErr); err != nil {
				result.Error = err.Error()
			}
		}
		result.Checked = time.Now().UTC()
		if ctx.Err() != nil {
			return
		}
		if servers == m.servers.Load() {
			report(ctx, result)
		}
		var wait time.Duration
		wait, failures = NextWait(cfg.Interval, failures, result.Error != "" || (!cfg.ForwardOnly && !result.Mapped.IsValid()))
		timer.Reset(wait)
		select {
		case <-ctx.Done():
		case <-timer.C:
			reason = "periodic"
			if failures > 0 {
				reason = "retry"
			}
		case <-m.check:
			reason = "requested"
		}
	}
}

// 失败后的快速重试：映射丢失或保活失败时，先以 FastRetryDelay 连续重试 FastRetries 次，
// 再回到正常间隔。这里不做退避：TCP 保活连接和 UDP 的 STUN 请求本身就在维持 NAT 映射，
// 拉长间隔只会让映射更容易过期。
const (
	FastRetries    = 3
	FastRetryDelay = 3 * time.Second
)

// NextWait 根据本轮结果返回下次检测前的等待时间和更新后的连续失败次数。
func NextWait(interval time.Duration, failures int, failed bool) (time.Duration, int) {
	if !failed {
		return interval, 0
	}
	failures++
	if failures <= FastRetries && FastRetryDelay < interval {
		return FastRetryDelay, failures
	}
	return interval, failures
}

func refreshKeeper(ctx context.Context, client *http.Client, endpoint string) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodHead, endpoint, nil)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		var urlError *url.Error
		if errors.As(err, &urlError) {
			return urlError.Err
		}
		return err
	}
	defer response.Body.Close()
	if response.Close {
		return errors.New("HTTP server closed the keepalive connection")
	}
	return nil
}

func (m *Mapper) observe(ctx context.Context, servers *[]string, attempt func(string, int, error)) (netip.AddrPort, string, error) {
	var failures []error
	for _, server := range *servers {
		if ctx.Err() != nil {
			return netip.AddrPort{}, "", ctx.Err()
		}
		if servers != m.servers.Load() {
			return netip.AddrPort{}, "", context.Canceled
		}
		if attempt != nil {
			attempt(server, 1, nil)
		}
		mapped, err := m.observeAt(ctx, server)
		if err == nil {
			return mapped, server, nil
		}
		if attempt != nil {
			attempt(server, 1, err)
		}
		failures = append(failures, fmt.Errorf("%s: %w", server, err))
	}
	return netip.AddrPort{}, "", fmt.Errorf("TCP STUN: %w", errors.Join(failures...))
}

func (m *Mapper) observeAt(parent context.Context, server string) (netip.AddrPort, error) {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	conn, err := dialShared(ctx, m.local, server)
	if err != nil {
		return netip.AddrPort{}, err
	}
	defer conn.Close()
	// This one-shot probe must be able to reuse its TCP tuple next time.
	// The separate HTTP connection keeps the mapping active.
	_ = conn.(*net.TCPConn).SetLinger(0)
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return netip.AddrPort{}, err
	}
	return stun.ExchangeTCP(conn)
}

func (m *Mapper) forward(ctx context.Context, target string, activity func(string), counters *traffic.Counters, limit int) {
	stop := context.AfterFunc(ctx, func() { _ = m.listener.Close() })
	defer stop()
	var connections sync.WaitGroup
	defer connections.Wait()
	if limit <= 0 {
		limit = 1024
	}
	slots := make(chan struct{}, limit)
	var warned time.Time
	for {
		client, err := m.listener.Accept()
		if err != nil {
			m.cancel()
			return
		}
		select {
		case slots <- struct{}{}:
			connections.Go(func() {
				defer func() { <-slots }()
				forwardConnection(ctx, client, target, activity, counters)
			})
		default:
			_ = client.Close()
			// 达到上限时提示一次，之后每分钟最多一次，避免刷满日志。
			if activity != nil && time.Since(warned) >= time.Minute {
				warned = time.Now()
				activity(fmt.Sprintf("TCP 并发连接已达上限 %d，新连接被拒绝", limit))
			}
		}
	}
}

func forwardConnection(ctx context.Context, client net.Conn, target string, activity func(string), counters *traffic.Counters) {
	defer client.Close()
	if secured, ok := client.(*tls.Conn); ok {
		handshakeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := secured.HandshakeContext(handshakeCtx)
		cancel()
		if err != nil {
			if activity != nil {
				activity("TCP TLS 握手失败")
			}
			return
		}
	}
	dialer := net.Dialer{Timeout: 5 * time.Second}
	upstream, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		if activity != nil {
			activity("TCP 转发目标连接失败")
		}
		return
	}
	if activity != nil {
		activity("TCP 转发目标连接成功")
	}
	defer upstream.Close()
	defer counters.Open()()
	stop := context.AfterFunc(ctx, func() {
		_ = client.Close()
		_ = upstream.Close()
	})
	defer stop()

	halfClose := func(dst, source net.Conn, add func(int)) {
		if _, err := traffic.Copy(dst, source, add); err == nil {
			if err := dst.(interface{ CloseWrite() error }).CloseWrite(); err == nil {
				return
			}
		}
		_ = dst.Close()
		_ = source.Close()
	}
	var upload sync.WaitGroup
	upload.Go(func() { halfClose(upstream, client, counters.AddIn) })
	halfClose(client, upstream, counters.AddOut)
	upload.Wait()
}
