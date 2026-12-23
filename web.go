package main

import (
	"context"
	"crypto/tls"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"starpanel/internal/acme"
	"starpanel/internal/ddns"
	"starpanel/internal/easytier"
	"starpanel/internal/mgmtweb"
	"starpanel/internal/outbound"
	"starpanel/internal/proxy"
	"starpanel/internal/publish"
	"starpanel/internal/punch"
	"starpanel/internal/rules"
	"starpanel/internal/stun"
	"starpanel/internal/stunconfig"
	"starpanel/internal/sysstat"
	"starpanel/internal/tcpmap"
)

//go:embed favicon.ico
var favicon []byte

type stunSummary struct {
	Responded int
	Endpoints []string
	Verdict   string
}

func summarizeSTUN(report *stun.Report) stunSummary {
	var summary stunSummary
	seen := make(map[string]bool)
	for _, sample := range report.Samples {
		if sample.Mapped == "" {
			continue
		}
		summary.Responded++
		if !seen[sample.Mapped] {
			seen[sample.Mapped] = true
			summary.Endpoints = append(summary.Endpoints, sample.Mapped)
		}
	}
	switch {
	case len(report.Samples) == 0:
		summary.Verdict = "当前没有配置 STUN 服务器。"
	case summary.Responded == 0:
		summary.Verdict = "所有已配置地址均未返回有效映射，本次无法判断 UDP 打洞是否可行。"
	case report.Mapping == "same-across-tested-destinations":
		summary.Verdict = "多个目标看到同一映射，可以继续做双端测试确认 UDP 是否能直连。"
	case report.Mapping == "varies-across-tested-destinations":
		summary.Verdict = "外部映射随目标变化，UDP 打洞可能受限，需要用实际对端测试。"
	default:
		summary.Verdict = "只有一个目标可用于判断，已发现外部映射，但无法判断映射是否会随目标变化。"
	}
	return summary
}

type webConfig struct {
	network      string
	stunServers  []string
	stunOverride bool
	tcpObservers []string
	rendezvous   string
	accessKey    string
	webhook      string
	token        string
	publishUDP   bool
	verifyURL    string
	publicHost   string
	publicPort   uint16
	portFile     string
	tcp          tcpmap.Config
}

type webStatus struct {
	Busy         string          `json:"busy,omitempty"`
	Probe        *stun.Report    `json:"stun,omitempty"`
	ProbeAt      time.Time       `json:"stun_checked_at"`
	TCPProbe     *stun.Report    `json:"tcp_stun,omitempty"`
	TCPProbeAt   time.Time       `json:"tcp_stun_checked_at,omitzero"`
	Punch        *punch.Result   `json:"punch,omitempty"`
	PunchError   string          `json:"punch_error,omitempty"`
	HTTPS        *publish.Update `json:"https,omitempty"`
	HTTPSError   string          `json:"https_error,omitempty"`
	ProbeWebhook string          `json:"probe_webhook,omitempty"`
	PunchWebhook string          `json:"punch_webhook,omitempty"`
	TCP          *tcpmap.Report  `json:"tcp_mapping,omitempty"`
	TCPWebhook   string          `json:"tcp_webhook,omitempty"`
}

const (
	probeJob    = "网络检测"
	tcpProbeJob = "TCP 网络检测"
	punchJob    = "双方 UDP 直连测试"
)

type webApp struct {
	mgmt         *mgmtweb.Server // HTTPS 直连时运行监听；其他部署方式为 nil
	webPortsPath string
	handler      http.Handler
	ctx          context.Context
	cfg          webConfig
	socket       *net.UDPConn
	featMu       sync.RWMutex
	features     *featureHub
	rules        *rules.Manager
	ddns         *ddns.Manager
	proxy        *proxy.Manager
	acme         *acme.Manager
	easytier     *easytier.Manager
	outbound     *outbound.Store
	// netSocket 是 starpanel-net 的 Unix socket 路径，由它创建虚拟网卡。
	netSocket string
	started   time.Time
	// stats 定时采样进程资源占用，供「运行状态」页使用。
	stats        *sysstat.Sampler
	tlsMode      string
	stunSettings *stunconfig.Store
	inheritedTCP *tcpmap.Mapper
	stunApplyMu  sync.Mutex
	host         string
	adminAuth    *adminAuth
	integration  *ruleIntegration
	csrf         string
	mu           sync.Mutex
	state        webStatus
	code         string
	sent         map[string]publish.Update
	sentMu       sync.Mutex
	stopped      bool
	jobs         sync.WaitGroup
}

func runWeb(ctx context.Context, args []string) error {
	var cfg webConfig
	flags := flag.NewFlagSet("web", flag.ContinueOnError)
	listen := flags.String("listen", "127.0.0.1:8789", "management listen address (non-loopback uses HTTPS; a self-signed certificate is generated when -tls-cert is not given)")
	publicURL := flags.String("public-url", "", "external HTTPS management origin when using a domain or reverse proxy")
	cert := flags.String("tls-cert", "", "management HTTPS certificate chain file")
	keyFile := flags.String("tls-key", "", "management HTTPS private key file")
	rulesFile := flags.String("rules-file", "", "persistent rule configuration file")
	netSocket := flags.String("net-socket", defaultNetSocket, "Unix socket of the starpanel-net container that creates virtual network interfaces")
	flags.StringVar(&cfg.network, "udp-network", "udp4", "UDP network, udp4 or udp6")
	bind := flags.String("udp-bind", ":0", "reusable local UDP socket address")
	servers := flags.String("stun", stun.DefaultServers, "comma-separated STUN host:port endpoints")
	flags.StringVar(&cfg.rendezvous, "rendezvous", "", "rendezvous UDP host:port for two-peer tests")
	flags.StringVar(&cfg.webhook, "webhook", "", "HTTPS URL accepting JSON POST updates")
	flags.BoolVar(&cfg.publishUDP, "publish-udp", false, "also send UDP observations and direct-test results to the webhook")
	flags.StringVar(&cfg.verifyURL, "verify-url", "", "external HTTPS verifier URL, ending in /verify")
	flags.StringVar(&cfg.publicHost, "public-host", "", "DNS hostname on the target HTTPS certificate")
	port := flags.Uint("public-port", 0, "current externally mapped TCP port")
	flags.StringVar(&cfg.portFile, "public-port-file", "", "file containing the current externally mapped TCP port")
	interval := flags.Duration("interval", 30*time.Second, "probe and publish interval; 0 runs only on demand")
	flags.StringVar(&cfg.tcp.Listen, "tcp-listen", "", "enable TCP mapping at local IPv4:port")
	flags.StringVar(&cfg.tcp.Target, "tcp-target", "", "local web service host:port to forward to")
	tcpServers := flags.String("tcp-stun", tcpmap.DefaultServers, "comma-separated TCP STUN host:port endpoints")
	flags.StringVar(&cfg.tcp.Keepalive, "tcp-keepalive", tcpmap.DefaultKeepalive, "HTTP(S) URL for the separate TCP keepalive connection")
	flags.DurationVar(&cfg.tcp.Interval, "tcp-interval", 15*time.Second, "TCP mapping refresh interval (5s or more)")
	flags.StringVar(&cfg.tcp.CertFile, "tcp-tls-cert", "", "certificate chain to terminate HTTPS on the TCP forwarder")
	flags.StringVar(&cfg.tcp.KeyFile, "tcp-tls-key", "", "private key to terminate HTTPS on the TCP forwarder")
	if err := parseFlags(flags, args); err != nil {
		return err
	}
	var tcpOverride bool
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "stun":
			cfg.stunOverride = true
		case "tcp-stun":
			tcpOverride = true
		}
	})
	listenIP, _, err := net.SplitHostPort(*listen)
	if err != nil {
		return err
	}
	ip, err := netip.ParseAddr(listenIP)
	if err != nil || ip.IsUnspecified() || ip.IsMulticast() {
		return errors.New("the management address must use a specific IP, such as 127.0.0.1")
	}
	if (*cert == "") != (*keyFile == "") {
		return errors.New("-tls-cert and -tls-key must be given together")
	}
	if *rulesFile == "" {
		configDir, err := os.UserConfigDir()
		if err != nil {
			return fmt.Errorf("find rule configuration directory: %w", err)
		}
		*rulesFile = filepath.Join(configDir, "starpanel", "rules.json")
	}
	tlsMode := "none"
	if *cert != "" {
		tlsMode = "custom"
	} else if *publicURL != "" {
		tlsMode = "proxy"
	}
	if !ip.IsLoopback() && *cert == "" {
		tlsMode = "self-signed"
		// 非回环监听必须使用 TLS。没有提供证书时自动生成自签名证书，普通用户无需自备证书；
		// 浏览器首次访问会提示证书不受信任，可对照启动日志里的指纹确认后信任。
		var fingerprint string
		*cert, *keyFile, fingerprint, err = ensureSelfSignedCert(*rulesFile+".tls", ip, time.Now())
		if err != nil {
			return fmt.Errorf("prepare self-signed management certificate: %w", err)
		}
		log.Printf("未提供 -tls-cert/-tls-key，使用自签名证书 %s（SHA-256 指纹 %s）。浏览器会提示证书不受信任，核对指纹后选择继续访问即可；也可用 -tls-cert/-tls-key 换成自己的证书。", *cert, fingerprint)
	}
	if *publicURL != "" {
		u, err := url.Parse(*publicURL)
		if err != nil || !publish.HTTPSURL(*publicURL) || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery {
			return errors.New("-public-url must be an HTTPS origin such as https://panel.example.com")
		}
		*publicURL = "https://" + u.Host
	}
	auth, password, err := loadAdminAuth(*rulesFile+".admin.json", *cert != "" || *publicURL != "")
	if err != nil {
		return err
	}
	// 「保持登录」的会话持久化到规则文件旁，重启和更新部署后不必重新登录。
	auth.setSessionStore(*rulesFile+".sessions.json", password)
	integration, err := loadRuleIntegration()
	if err != nil {
		return err
	}
	if cfg.network != "udp4" && cfg.network != "udp6" {
		return errors.New("-udp-network must be udp4 or udp6")
	}
	if *port > 65535 || *interval < 0 || (*interval > 0 && *interval < 5*time.Second) {
		return errors.New("port must be at most 65535 and interval must be 0 or at least 5s")
	}
	cfg.publicPort = uint16(*port)
	cfg.publicHost = strings.ToLower(strings.TrimSuffix(cfg.publicHost, "."))
	cfg.accessKey = os.Getenv("NAT_TRAVERSE_KEY")
	cfg.token = os.Getenv("NAT_TRAVERSE_WEBHOOK_TOKEN")
	if (cfg.tcp.Listen == "") != (cfg.tcp.Target == "") {
		return errors.New("-tcp-listen and -tcp-target must be supplied together")
	}
	if cfg.tcp.Listen == "" && (cfg.tcp.CertFile != "" || cfg.tcp.KeyFile != "") {
		return errors.New("TCP TLS options require -tcp-listen and -tcp-target")
	}
	if cfg.tcp.Listen != "" {
		if cfg.portFile != "" || cfg.publicPort != 0 {
			return errors.New("TCP mapping replaces -public-port and -public-port-file")
		}
		if cfg.tcp.Interval < 5*time.Second {
			return errors.New("-tcp-interval must be at least 5s")
		}
	}
	if tcpOverride {
		for _, server := range strings.Split(*tcpServers, ",") {
			if server = strings.TrimSpace(server); server != "" {
				if _, _, err := net.SplitHostPort(server); err != nil {
					return err
				}
				cfg.tcpObservers = append(cfg.tcpObservers, server)
			}
		}
		if len(cfg.tcpObservers) == 0 {
			return errors.New("-tcp-stun requires at least one server")
		}
	}
	if (cfg.webhook != "" && !publish.HTTPSURL(cfg.webhook)) || (cfg.verifyURL != "" && !publish.HTTPSURL(cfg.verifyURL)) {
		return errors.New("webhook and verifier URLs must use HTTPS")
	}
	if cfg.publishUDP && cfg.webhook == "" {
		return errors.New("-publish-udp requires -webhook")
	}
	if cfg.verifyURL != "" && (cfg.publicHost == "" || (cfg.tcp.Listen == "" && cfg.portFile == "" && cfg.publicPort == 0)) {
		return errors.New("-verify-url requires -public-host and either -tcp-listen, -public-port or -public-port-file")
	}
	if (cfg.verifyURL != "" || cfg.rendezvous != "") && len(cfg.accessKey) < 32 {
		return errors.New("NAT_TRAVERSE_KEY must contain at least 32 bytes")
	}
	for _, address := range strings.Split(*servers, ",") {
		address = strings.TrimSpace(address)
		if address == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(address); err != nil {
			return err
		}
		cfg.stunServers = append(cfg.stunServers, address)
	}
	addr, err := net.ResolveUDPAddr(cfg.network, *bind)
	if err != nil {
		return err
	}
	socket, err := net.ListenUDP(cfg.network, addr)
	if err != nil {
		return err
	}
	defer socket.Close()
	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	defer listener.Close()
	// 网页中保存的端口只在 HTTPS 直连时生效；回环 HTTP 与反向代理之后的部署保持启动参数。
	webPortsPath := *rulesFile + ".web.json"
	managed := *cert != "" && *publicURL == ""
	var ports webPorts
	if managed {
		if ports, err = loadWebPorts(webPortsPath); err != nil {
			return fmt.Errorf("load web ports: %w", err)
		}
		if saved := ports.Port; saved != 0 && saved != listener.Addr().(*net.TCPAddr).Port {
			next, err := net.Listen("tcp", net.JoinHostPort(ip.String(), strconv.Itoa(saved)))
			if err != nil {
				// 不能因为端口被别的服务占用而进不去管理界面。
				log.Printf("无法监听网页中设置的端口 %d：%s；暂用启动参数 %s", saved, mgmtweb.Explain(err), *listen)
			} else {
				listener.Close()
				listener = next
				defer next.Close()
			}
		}
	}
	csrf, err := punch.NewPairCode()
	if err != nil {
		return err
	}
	jobCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	settings, err := stunconfig.Open(*rulesFile+".stun.json",
		strings.Split(tcpmap.DefaultServers, ","), strings.Split(stun.DefaultServers, ","))
	if err != nil {
		return fmt.Errorf("load STUN settings: %w", err)
	}
	proxies, err := outbound.Open(*rulesFile + ".outbound.json")
	if err != nil {
		return fmt.Errorf("load outbound proxies: %w", err)
	}
	settings.Transport = proxies.Transport
	if tcpOverride {
		cfg.tcp.Servers = cfg.tcpObservers
	} else {
		cfg.tcp.Servers = settings.Servers("tcp")
	}
	app := &webApp{
		ctx: jobCtx, cfg: cfg, socket: socket, host: listener.Addr().String(), csrf: csrf,
		sent: make(map[string]publish.Update), stunSettings: settings, outbound: proxies, netSocket: *netSocket,
		adminAuth: auth, integration: integration, started: time.Now(), tlsMode: tlsMode,
	}
	if *publicURL != "" {
		app.host = strings.TrimPrefix(*publicURL, "https://")
	}
	app.stats = sysstat.New(sysstat.DefaultInterval, sysstat.DefaultHistory, app.activity)
	app.jobs.Add(1)
	go func() {
		defer app.jobs.Done()
		app.stats.Run(jobCtx)
	}()
	var legacyTCP netip.AddrPort
	if cfg.tcp.Listen != "" {
		target, err := net.ResolveTCPAddr("tcp", cfg.tcp.Target)
		if err != nil {
			return err
		}
		admin := listener.Addr().(*net.TCPAddr)
		if target.Port == admin.Port && target.IP.Equal(admin.IP) {
			return errors.New("TCP mapping target must not be the local management UI")
		}
		cfg.tcp.Target = target.String()
		mapper, err := tcpmap.Start(jobCtx, cfg.tcp, app.updateTCP)
		if err != nil {
			return err
		}
		defer mapper.Close()
		if !tcpOverride {
			app.inheritedTCP = mapper
		}
		legacyTCP, _ = netip.ParseAddrPort(mapper.Addr().String())
		log.Printf("TCP mapping listening on %s, forwarding to %s", mapper.Addr(), cfg.tcp.Target)
	}
	admin, _ := netip.ParseAddrPort(listener.Addr().String())
	var mgmt *mgmtweb.Server
	if managed {
		pair, err := tls.LoadX509KeyPair(*cert, *keyFile)
		if err != nil {
			return fmt.Errorf("load management certificate: %w", err)
		}
		mgmt = mgmtweb.New(ip.String(), &pair, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { app.handler.ServeHTTP(w, r) }))
		app.mgmt, app.webPortsPath = mgmt, webPortsPath
	}
	// 每个功能只在开启时才创建管理器；关闭时没有协程、监听或定时器。
	if app.features, err = openFeatureHub(*rulesFile + ".features.json"); err != nil {
		return err
	}
	app.registerFeatures(jobCtx, rules.Options{
		Path: *rulesFile, VerifyKey: cfg.accessKey, WebhookToken: cfg.token,
		Admin: admin, ReservedTCP: legacyTCP, DefaultServers: settings.Servers,
		AdminFunc: func() netip.AddrPort {
			if mgmt == nil {
				return admin
			}
			current, _ := netip.ParseAddrPort(mgmt.Addr())
			if !current.IsValid() || current.Port() == 0 {
				return admin
			}
			return current
		},
	}, *rulesFile)
	if err = app.features.StartEnabled(); err != nil {
		return err
	}
	defer app.features.Close()
	pollDone := make(chan struct{})
	go func() {
		defer close(pollDone)
		if *interval == 0 {
			return
		}
		app.start(probeJob, app.probe)
		ticker := time.NewTicker(*interval)
		defer ticker.Stop()
		for {
			select {
			case <-jobCtx.Done():
				return
			case <-ticker.C:
				app.start(probeJob, app.probe)
			}
		}
	}()
	defer func() {
		cancel()
		app.mu.Lock()
		app.stopped = true
		app.mu.Unlock()
		<-pollDone
		_ = socket.Close()
		app.jobs.Wait()
	}()
	origin := *publicURL
	if origin == "" {
		scheme := "http"
		if *cert != "" {
			scheme = "https"
		}
		origin = scheme + "://" + listener.Addr().String()
	}
	log.Printf("StarPanel listening on %s, open %s/", listener.Addr(), origin)
	if mgmt == nil {
		return serveHTTP(ctx, listener, app.routes(), *cert, *keyFile)
	}
	// 由 mgmtweb 接管监听：关闭启动时占位的监听，再按同一端口打开，之后端口可在运行中修改。
	mgmtPort := listener.Addr().(*net.TCPAddr).Port
	app.handler = app.routes()
	listener.Close()
	if err := mgmt.Start(mgmtPort); err != nil {
		return err
	}
	return mgmt.Wait(ctx)
}

func (a *webApp) routes() http.Handler {
	mux := http.NewServeMux()
	// 新版前端（web/dist）兜底所有页面路径；具体的接口路由优先匹配。
	mux.Handle("GET /", spaHandler())
	a.overviewRoutes(mux)
	a.webPortRoutes(mux)
	a.systemRoutes(mux)
	mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/vnd.microsoft.icon")
		_, _ = w.Write(favicon)
	})
	mux.HandleFunc("GET /api/status", func(w http.ResponseWriter, _ *http.Request) {
		a.mu.Lock()
		snapshot := a.state
		a.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(snapshot)
	})
	a.diagnosticAPIRoutes(mux)
	a.diagnosticToolRoutes(mux)
	if a.features != nil {
		a.featureRoutes(mux)
	}
	if a.features != nil || a.rules != nil {
		a.ruleRoutes(mux)
	}
	if a.outbound != nil {
		a.outboundRoutes(mux)
	}
	if a.stunSettings != nil {
		a.stunRoutes(mux)
	}
	if a.features != nil || a.ddns != nil {
		a.ddnsRoutes(mux)
	}
	if a.features != nil || a.proxy != nil {
		a.proxyRoutes(mux)
	}
	if a.features != nil || a.acme != nil {
		a.acmeRoutes(mux)
	}
	if a.features != nil || a.easytier != nil {
		a.easytierRoutes(mux)
	}
	var browser http.Handler = mux
	if a.adminAuth != nil {
		browser = a.adminAuth.wrap(mux)
	}
	api := http.NewServeMux()
	if a.integration != nil && (a.features != nil || a.rules != nil) {
		api.HandleFunc("GET /api/v1/rules/{id}/endpoint", a.integration.endpoint(a.rulesM))
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if !a.allowedHost(r.Host) {
			http.Error(w, "invalid Host", http.StatusForbidden)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/v1/") {
			api.ServeHTTP(w, r)
			return
		}
		browser.ServeHTTP(w, r)
	})
}

// start returns the current job's label if the UDP socket is already in use.
func (a *webApp) start(label string, task func()) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.state.Busy != "" || a.stopped {
		return a.state.Busy
	}
	a.jobs.Add(1)
	a.state.Busy = label
	go func() {
		defer a.jobs.Done()
		task()
		a.mu.Lock()
		a.state.Busy = ""
		a.mu.Unlock()
	}()
	return ""
}

func (a *webApp) probe() {
	global := a.globalDiagnosticServers("udp")
	selected := a.diagnosticServers("udp", global)
	report := a.probeUDP(selected)
	addRegions(&report)
	a.mu.Lock()
	a.state.Probe = &report
	a.state.ProbeAt = time.Now().UTC()
	a.mu.Unlock()
	var https *publish.Update
	var verifyError string
	var messages []string
	if a.cfg.publishUDP {
		publicationReport := report
		if !slices.Equal(selected, global) {
			// Diagnostic-only picks must not change legacy Webhook publication.
			publicationReport = a.probeUDP(global)
		}
		if endpoint, ok := observedEndpoint(publicationReport); ok {
			messages = append(messages, a.deliver(publish.ObservedUDP(endpoint), false))
		} else {
			a.forget("udp_mapping_observed")
		}
	}
	if a.cfg.verifyURL != "" && a.cfg.tcp.Listen == "" {
		update, err := a.verifyHTTPS()
		if err != nil {
			verifyError = err.Error()
			a.forget("https_endpoint_verified")
		} else {
			https = &update
			if a.cfg.webhook != "" {
				messages = append(messages, a.deliver(update, false))
			}
		}
	}
	a.mu.Lock()
	if a.cfg.tcp.Listen == "" {
		a.state.HTTPS = https
		a.state.HTTPSError = verifyError
	}
	a.state.ProbeWebhook = strings.Join(messages, " / ")
	a.mu.Unlock()
}

func (a *webApp) probeUDP(servers []string) stun.Report {
	ctx, cancel := context.WithTimeout(a.ctx, 18*time.Second)
	defer cancel()
	return stun.Probe(ctx, a.socket, a.cfg.network, servers)
}

func (a *webApp) verifyHTTPS() (publish.Update, error) {
	port := a.cfg.publicPort
	if a.cfg.portFile != "" {
		content, err := os.ReadFile(a.cfg.portFile)
		if err != nil {
			return publish.Update{}, err
		}
		value, err := strconv.ParseUint(strings.TrimSpace(string(content)), 10, 16)
		if err != nil || value == 0 {
			return publish.Update{}, errors.New("public port file must contain one TCP port from 1 to 65535")
		}
		port = uint16(value)
	}
	return publish.Verify(a.ctx, a.cfg.verifyURL, a.cfg.accessKey, publish.Target{Hostname: a.cfg.publicHost, Port: port})
}

func (a *webApp) testPunch(cfg punch.Config) {
	ctx, cancel := context.WithTimeout(a.ctx, 38*time.Second)
	defer cancel()
	result, err := punch.Run(ctx, a.socket, a.cfg.network, cfg)
	var delivery, failure string
	if err != nil {
		failure = err.Error()
	}
	if result.Verified && a.cfg.publishUDP {
		if endpoint, err := netip.ParseAddrPort(result.Public); err == nil && publish.PublicEndpoint(endpoint) {
			delivery = a.deliver(publish.VerifiedUDP(endpoint, result.Finished), true)
		}
	}
	a.mu.Lock()
	a.state.Punch = &result
	a.state.PunchError = failure
	a.state.PunchWebhook = delivery
	a.mu.Unlock()
}

func (a *webApp) deliver(update publish.Update, always bool) string {
	return a.deliverWithContext(a.ctx, update, always)
}

func (a *webApp) deliverWithContext(ctx context.Context, update publish.Update, always bool) string {
	a.sentMu.Lock()
	last := a.sent[update.Event]
	a.sentMu.Unlock()
	if !always && last.Address == update.Address && last.Port == update.Port && last.URL == update.URL {
		return update.Event + " 地址与端口未变"
	}
	if err := publish.Send(ctx, a.cfg.webhook, a.cfg.token, update); err != nil {
		return update.Event + " Webhook 发送失败，" + err.Error()
	}
	a.sentMu.Lock()
	a.sent[update.Event] = update
	a.sentMu.Unlock()
	return update.Event + " 已发送"
}

func (a *webApp) forget(event string) {
	a.sentMu.Lock()
	delete(a.sent, event)
	a.sentMu.Unlock()
}

func observedEndpoint(report stun.Report) (netip.AddrPort, bool) {
	var observed netip.AddrPort
	for _, sample := range report.Samples {
		endpoint, err := netip.ParseAddrPort(sample.Mapped)
		if err != nil {
			continue
		}
		if !publish.PublicEndpoint(endpoint) || (observed.IsValid() && observed != endpoint) {
			return netip.AddrPort{}, false
		}
		observed = endpoint
	}
	return observed, observed.IsValid()
}
