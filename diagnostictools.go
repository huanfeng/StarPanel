package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"starpanel/internal/ddns"
)

// 网络诊断里的即时检测：公网 IP、连通性、DNS 解析与 HTTPS 证书。
// 都是带超时的同步请求，不占用 STUN 检测的任务锁。

func (a *webApp) diagnosticToolRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/diagnostics/public-ip", a.toolHandler(publicIPCheck))
	mux.HandleFunc("POST /api/diagnostics/connect", a.toolHandler(connectCheck))
	mux.HandleFunc("POST /api/diagnostics/dns", a.toolHandler(dnsCheck))
	mux.HandleFunc("POST /api/diagnostics/tls", a.toolHandler(tlsCheck))
}

type toolInput struct {
	Target string `json:"target"`
}

func (a *webApp) toolHandler(run func(context.Context, string) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !a.allowMutation(w, r) {
			return
		}
		var in toolInput
		if r.ContentLength != 0 && !decodeWebJSON(w, r, &in) {
			writeRuleJSON(w, http.StatusBadRequest, map[string]string{"error": "请求内容无效"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		result, err := run(ctx, strings.TrimSpace(in.Target))
		if err != nil {
			writeRuleJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeRuleJSON(w, http.StatusOK, result)
	}
}

func millis(start time.Time) int64 { return time.Since(start).Milliseconds() }

// ───── 公网 IP 与 NAT ─────

type publicIPFamily struct {
	Address string `json:"address,omitempty"`
	Source  string `json:"source,omitempty"`
	Error   string `json:"error,omitempty"`
	Millis  int64  `json:"ms"`
	// OnInterface 表示公网地址就在本机网卡上（没有 NAT）。
	OnInterface bool `json:"on_interface"`
}

type publicIPResult struct {
	// OutboundIPv4 是默认路由所在网卡的 IPv4（访问公网时用的本机地址）。
	OutboundIPv4 string              `json:"outbound_ipv4,omitempty"`
	IPv4         publicIPFamily      `json:"ipv4"`
	IPv6         publicIPFamily      `json:"ipv6"`
	Interfaces   []ddns.NetInterface `json:"interfaces"`
	CarrierNAT   bool                `json:"carrier_nat"`
	Verdicts     []string            `json:"verdicts"`
}

var carrierNATRange = netip.MustParsePrefix("100.64.0.0/10")

func publicIPCheck(ctx context.Context, _ string) (any, error) {
	result := publicIPResult{Interfaces: []ddns.NetInterface{}, Verdicts: []string{}}
	local := map[netip.Addr]bool{}
	for _, iface := range ddns.SystemInterfaces() {
		var kept []string
		for _, raw := range iface.Addresses {
			addr, err := netip.ParseAddr(raw)
			if err != nil || addr.IsLoopback() || addr.IsLinkLocalUnicast() {
				continue
			}
			local[addr.Unmap()] = true
			kept = append(kept, raw)
		}
		if len(kept) > 0 {
			result.Interfaces = append(result.Interfaces, ddns.NetInterface{Name: iface.Name, Addresses: kept})
		}
	}
	// 只看默认出口：Tailscale 等组网工具的虚拟网卡也使用 100.64.0.0/10，不能据此判断运营商 NAT。
	if outbound := outboundAddr("udp4", "223.5.5.5:53"); outbound.IsValid() {
		result.OutboundIPv4 = outbound.String()
		result.CarrierNAT = carrierNATRange.Contains(outbound)
	}
	var wg sync.WaitGroup
	for _, f := range []struct {
		version string
		out     *publicIPFamily
	}{{"ipv4", &result.IPv4}, {"ipv6", &result.IPv6}} {
		wg.Go(func() {
			start := time.Now()
			addr, source, err := ddns.PublicIP(ctx, f.version)
			f.out.Millis = millis(start)
			if err != nil {
				f.out.Error = "未获取到（查询服务都不可达）"
				if ctx.Err() != nil {
					f.out.Error = "查询超时"
				}
				return
			}
			f.out.Address, f.out.Source, f.out.OnInterface = addr.String(), source, local[addr.Unmap()]
		})
	}
	wg.Wait()
	switch {
	case result.IPv4.Address == "":
		result.Verdicts = append(result.Verdicts, "未能获取公网 IPv4，可能没有 IPv4 出口或查询服务不可达。")
	case result.IPv4.OnInterface:
		result.Verdicts = append(result.Verdicts, "本机网卡直接持有公网 IPv4（无 NAT），放行防火墙即可对外提供服务。")
	case result.CarrierNAT:
		result.Verdicts = append(result.Verdicts, "出口网卡是运营商级 NAT 地址（100.64.0.0/10），路由器端口映射无法从外网访问，需要 STUN 穿透或改用 IPv6。")
	default:
		result.Verdicts = append(result.Verdicts, "本机位于 NAT 之后。若路由器 WAN 口地址与公网 IPv4 相同，可用端口映射或 UPnP；不同则处于运营商级 NAT，需要 STUN 穿透。")
	}
	switch {
	case result.IPv6.Address == "":
		result.Verdicts = append(result.Verdicts, "未能获取公网 IPv6，当前网络可能没有 IPv6 出口。")
	case result.IPv6.OnInterface:
		result.Verdicts = append(result.Verdicts, "IPv6 可用，本机持有全局 IPv6 地址；外网能否访问取决于路由器的 IPv6 防火墙。")
	default:
		result.Verdicts = append(result.Verdicts, "IPv6 可以出网，但出口地址不在本机网卡上（可能经过代理或 NAT66）。")
	}
	return result, nil
}

// outboundAddr 返回访问 remote 时系统选用的本机地址。UDP「连接」只查路由表，不发送任何数据。
func outboundAddr(network, remote string) netip.Addr {
	conn, err := net.Dial(network, remote)
	if err != nil {
		return netip.Addr{}
	}
	defer conn.Close()
	if addr, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		ip, _ := netip.AddrFromSlice(addr.IP)
		return ip.Unmap()
	}
	return netip.Addr{}
}

// ───── 连通性 ─────

type connectResult struct {
	Kind       string `json:"kind"` // tcp 或 http
	Target     string `json:"target"`
	Remote     string `json:"remote,omitempty"`
	Millis     int64  `json:"ms"`
	Status     int    `json:"status,omitempty"`
	StatusText string `json:"status_text,omitempty"`
	Location   string `json:"location,omitempty"`
	Server     string `json:"server,omitempty"`
	TLS        string `json:"tls,omitempty"`
	Error      string `json:"error,omitempty"`
}

// connectCheck：http(s):// 开头时发一次 GET（不跟随跳转），否则把目标当作 host:port 建立 TCP 连接。
func connectCheck(ctx context.Context, target string) (any, error) {
	if target == "" || len(target) > 2048 {
		return nil, errors.New("请填写 host:port 或 http(s) 地址")
	}
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		return httpCheck(ctx, target)
	}
	host, port, err := net.SplitHostPort(target)
	if n, perr := strconv.Atoi(port); err != nil || host == "" || perr != nil || n < 1 || n > 65535 {
		return nil, errors.New("目标须为 host:port，或以 http:// / https:// 开头的地址")
	}
	result := connectResult{Kind: "tcp", Target: target}
	dialer := net.Dialer{Timeout: 8 * time.Second}
	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", target)
	result.Millis = millis(start)
	if err != nil {
		result.Error = describeNetError(err)
		return result, nil
	}
	result.Remote = conn.RemoteAddr().String()
	_ = conn.Close()
	return result, nil
}

func httpCheck(ctx context.Context, target string) (any, error) {
	u, err := url.Parse(target)
	if err != nil || u.Host == "" {
		return nil, errors.New("地址无效")
	}
	result := connectResult{Kind: "http", Target: target}
	var remote string
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DisableKeepAlives = true
	transport.Proxy = nil
	dialer := &net.Dialer{Timeout: 8 * time.Second}
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dialer.DialContext(ctx, network, addr)
		if err == nil {
			remote = conn.RemoteAddr().String()
		}
		return conn, err
	}
	client := http.Client{Transport: transport, Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, errors.New("地址无效")
	}
	req.Header.Set("User-Agent", "StarPanel-diagnostics")
	start := time.Now()
	res, err := client.Do(req)
	result.Millis, result.Remote = millis(start), remote
	if err != nil {
		result.Error = describeNetError(err)
		return result, nil
	}
	defer res.Body.Close()
	result.Status, result.StatusText = res.StatusCode, http.StatusText(res.StatusCode)
	result.Location, result.Server = res.Header.Get("Location"), res.Header.Get("Server")
	if res.TLS != nil {
		result.TLS = tls.VersionName(res.TLS.Version)
	}
	return result, nil
}

// describeNetError 把常见网络错误翻成中文，原始信息附在后面便于排查。
func describeNetError(err error) string {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		err = urlErr.Err
	}
	var dnsErr *net.DNSError
	var certErr *tls.CertificateVerificationError
	msg := err.Error()
	switch {
	case errors.As(err, &dnsErr):
		return "域名解析失败：" + dnsErr.Err
	case errors.As(err, &certErr):
		return "证书校验失败：" + certErr.Err.Error()
	case errors.Is(err, context.DeadlineExceeded) || strings.Contains(msg, "timeout"):
		return "连接超时（目标不可达、被防火墙丢弃或端口未开放）"
	case strings.Contains(msg, "refused"):
		return "连接被拒绝（目标主机可达，但端口没有服务监听）"
	case strings.Contains(msg, "no route") || strings.Contains(msg, "unreachable"):
		return "网络不可达：" + msg
	}
	return msg
}

// ───── DNS ─────

type dnsAnswer struct {
	Resolver string   `json:"resolver"`
	Label    string   `json:"label"`
	IPv4     []string `json:"ipv4"`
	IPv6     []string `json:"ipv6"`
	CNAME    string   `json:"cname,omitempty"`
	Millis   int64    `json:"ms"`
	Error    string   `json:"error,omitempty"`
}

var dnsResolvers = []struct{ addr, label string }{
	{"", "系统 DNS"},
	{"223.5.5.5:53", "阿里 DNS"},
	{"119.29.29.29:53", "腾讯 DNSPod"},
	{"1.1.1.1:53", "Cloudflare"},
	{"8.8.8.8:53", "Google"},
}

func dnsCheck(ctx context.Context, name string) (any, error) {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if u, err := url.Parse(name); err == nil && u.Host != "" {
		name = u.Hostname() // 允许直接粘贴网址
	}
	if name == "" || len(name) > 253 || strings.ContainsAny(name, " /:") {
		return nil, errors.New("请填写域名，例如 home.example.com")
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return nil, errors.New("请填写域名而不是 IP 地址")
	}
	answers := make([]dnsAnswer, len(dnsResolvers))
	var wg sync.WaitGroup
	for i, r := range dnsResolvers {
		wg.Go(func() {
			resolver := net.DefaultResolver
			if r.addr != "" {
				resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{Timeout: 4 * time.Second}).DialContext(ctx, network, r.addr)
				}}
			}
			ans := dnsAnswer{Resolver: r.addr, Label: r.label, IPv4: []string{}, IPv6: []string{}}
			lctx, cancel := context.WithTimeout(ctx, 6*time.Second)
			defer cancel()
			start := time.Now()
			addrs, err := resolver.LookupNetIP(lctx, "ip", name)
			ans.Millis = millis(start)
			if err != nil {
				ans.Error = describeNetError(err)
			}
			for _, addr := range addrs {
				if addr = addr.Unmap(); addr.Is4() {
					ans.IPv4 = append(ans.IPv4, addr.String())
				} else {
					ans.IPv6 = append(ans.IPv6, addr.String())
				}
			}
			slices.Sort(ans.IPv4)
			slices.Sort(ans.IPv6)
			if cname, err := resolver.LookupCNAME(lctx, name); err == nil && strings.TrimSuffix(cname, ".") != name {
				ans.CNAME = strings.TrimSuffix(cname, ".")
			}
			answers[i] = ans
		})
	}
	wg.Wait()
	return map[string]any{"name": name, "answers": answers}, nil
}

// ───── HTTPS 证书 ─────

type certInfo struct {
	Subject   string    `json:"subject"`
	Issuer    string    `json:"issuer"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	DNSNames  []string  `json:"dns_names,omitempty"`
}

type tlsResult struct {
	Address     string     `json:"address"`
	ServerName  string     `json:"server_name"`
	Remote      string     `json:"remote,omitempty"`
	Version     string     `json:"version,omitempty"`
	Millis      int64      `json:"ms"`
	Chain       []certInfo `json:"chain"`
	DaysLeft    int        `json:"days_left"`
	Trusted     bool       `json:"trusted"`
	VerifyError string     `json:"verify_error,omitempty"`
	Error       string     `json:"error,omitempty"`
}

func tlsCheck(ctx context.Context, target string) (any, error) {
	if u, err := url.Parse(target); err == nil && u.Host != "" {
		target = u.Host
	}
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		host, port = target, "443"
	}
	host = strings.TrimSuffix(strings.Trim(host, "[]"), ".")
	if host == "" || len(host) > 253 || strings.ContainsAny(host, " /") {
		return nil, errors.New("请填写域名，可带端口，例如 home.example.com:8443")
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return nil, errors.New("端口无效")
	}
	result := tlsResult{Address: net.JoinHostPort(host, port), ServerName: host, Chain: []certInfo{}}
	config := &tls.Config{InsecureSkipVerify: true} // 手动校验，校验失败也能展示证书内容
	if _, err := netip.ParseAddr(host); err != nil {
		config.ServerName = host
	}
	dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 8 * time.Second}, Config: config}
	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", result.Address)
	result.Millis = millis(start)
	if err != nil {
		result.Error = describeNetError(err)
		return result, nil
	}
	defer conn.Close()
	state := conn.(*tls.Conn).ConnectionState()
	result.Remote, result.Version = conn.RemoteAddr().String(), tls.VersionName(state.Version)
	for _, cert := range state.PeerCertificates {
		result.Chain = append(result.Chain, certInfo{Subject: certName(cert.Subject.CommonName, cert.Subject.Organization),
			Issuer: certName(cert.Issuer.CommonName, cert.Issuer.Organization), NotBefore: cert.NotBefore, NotAfter: cert.NotAfter, DNSNames: cert.DNSNames})
	}
	if len(state.PeerCertificates) == 0 {
		result.Error = "服务器没有返回证书"
		return result, nil
	}
	leaf := state.PeerCertificates[0]
	result.DaysLeft = int(time.Until(leaf.NotAfter).Hours() / 24)
	intermediates := x509.NewCertPool()
	for _, cert := range state.PeerCertificates[1:] {
		intermediates.AddCert(cert)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Intermediates: intermediates}); err != nil {
		result.VerifyError = describeCertError(err)
	} else {
		result.Trusted = true
	}
	return result, nil
}

func certName(cn string, org []string) string {
	if cn != "" {
		return cn
	}
	return strings.Join(org, ", ")
}

func describeCertError(err error) string {
	var hostErr x509.HostnameError
	var authErr x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	switch {
	case errors.As(err, &hostErr):
		return "证书不包含该域名（" + strings.Join(hostErr.Certificate.DNSNames, "、") + "）"
	case errors.As(err, &authErr):
		return "证书不是受信任的机构签发（自签名或缺少中间证书）"
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		return "证书已过期或尚未生效"
	}
	return fmt.Sprint(err)
}
