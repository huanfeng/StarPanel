// Package upnp 是一个最小的 UPnP IGD 客户端：通过 SSDP 找到网关，
// 用 WANIPConnection/WANPPPConnection 的 AddPortMapping 把外部端口映射到本机监听端口，
// 并定期续约；停止时删除映射。外部端口与本地端口相同，语义与 natpmp 包一致。
// 每次映射成功后用 GetSpecificPortMappingEntry 回读确认路由器确实记下了这条映射，
// 并用 GetExternalIPAddress 读取路由器的外网地址（内网地址说明上游还有一层 NAT）。
package upnp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	ssdpAddress   = "239.255.255.250:1900"
	leaseSeconds  = 600
	renewInterval = 60 * time.Second
	retryDelay    = 10 * time.Second
	discoverWait  = 3 * time.Second
	requestLimit  = 64 << 10
)

// Lease 维持一条网关映射，直到 Close 或上下文取消。
type Lease struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// Options 描述一条映射。Gateway 为空时使用发现到的第一个 IGD；
// 指定时只接受该地址上的设备（对应 Lucky 的「指定 UPnP 网关」）。
type Options struct {
	Source      netip.Addr // 本机监听的 IPv4，作为 NewInternalClient
	Gateway     netip.Addr // 可选
	Protocol    string     // tcp 或 udp
	Port        uint16     // 外部端口；未指定 Internal 时也是内部端口
	Description string
	// Internal 可选：把外部端口转到另一台主机或另一个端口（只打洞不转发时指向目标服务）。
	// 留空时映射到 Source:Port。
	Internal netip.AddrPort
}

// Report 是一次映射尝试的结果。
type Report struct {
	Err error
	// Confirmed 表示路由器回读到的映射与请求一致；Unconfirmed 表示路由器不支持回读，
	// 只能以添加成功为准。两者都为 false 且 Err 为空不会出现。
	Confirmed   bool
	Unconfirmed bool
	// ExternalIP 是路由器报告的外网地址，读取失败时为零值。
	ExternalIP netip.Addr
}

// DoubleNAT 表示路由器的外网地址本身是内网或运营商级 NAT 地址：
// UPnP 只打通了这一层，外层还要靠上游设备（光猫等）的映射。
func (r Report) DoubleNAT() bool {
	a := r.ExternalIP
	return a.IsValid() && (a.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(a) || a.IsLinkLocalUnicast())
}

func (o Options) internal() netip.AddrPort {
	if o.Internal.IsValid() {
		return o.Internal
	}
	return netip.AddrPortFrom(o.Source, o.Port)
}

// Start 在后台建立并续约映射。report 在每次尝试后调用，不得阻塞或调用 Close。
func Start(ctx context.Context, opts Options, report func(Report)) (*Lease, error) {
	return start(ctx, opts, discover, report)
}

type locator func(ctx context.Context, source, gateway netip.Addr) (string, error)

func start(ctx context.Context, opts Options, locate locator, report func(Report)) (*Lease, error) {
	opts.Protocol = strings.ToUpper(strings.TrimSuffix(strings.ToLower(opts.Protocol), "4"))
	if opts.Protocol != "TCP" && opts.Protocol != "UDP" {
		return nil, errors.New("UPnP 协议必须为 TCP 或 UDP")
	}
	if !opts.Source.Is4() || opts.Source.IsUnspecified() || opts.Port == 0 {
		return nil, errors.New("UPnP 需要具体的本机 IPv4 地址和非零端口")
	}
	if opts.Internal.IsValid() && (!opts.Internal.Addr().Is4() || opts.Internal.Port() == 0) {
		return nil, errors.New("UPnP 内部地址必须是 IPv4:端口")
	}
	if opts.Gateway.IsValid() && !opts.Gateway.Is4() {
		return nil, errors.New("UPnP 网关必须是 IPv4 地址")
	}
	if opts.Description == "" {
		opts.Description = "StarPanel"
	}
	ctx, cancel := context.WithCancel(ctx)
	lease := &Lease{cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(lease.done)
		maintain(ctx, opts, locate, report)
	}()
	return lease, nil
}

// Close 停止续约，并在有限时间内尝试删除映射。
func (l *Lease) Close() {
	l.cancel()
	<-l.done
}

func maintain(ctx context.Context, opts Options, locate locator, report func(Report)) {
	var gw *gateway
	permanent := false
	// owned 只在本进程的 AddPortMapping 成功后为 true；只删除自己建立的映射，
	// 避免在端口冲突（718）时把其他设备的同号映射删掉。
	owned := false
	defer func() {
		if gw != nil && owned {
			release, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = gw.deleteMapping(release, opts)
			cancel()
		}
	}()
	for ctx.Err() == nil {
		next := renewInterval
		var err error
		if gw == nil {
			gw, err = connect(ctx, opts, locate)
		}
		if gw != nil {
			lease := leaseSeconds
			if permanent {
				lease = 0
			}
			err = gw.addMapping(ctx, opts, lease)
			var fault *soapFault
			if errors.As(err, &fault) && fault.Code == 725 && !permanent {
				// 725 OnlyPermanentLeasesSupported：改用永久映射，停止时仍会删除。
				permanent = true
				err = gw.addMapping(ctx, opts, 0)
			}
			switch {
			case err == nil:
				owned = true
			case errors.As(err, &fault):
				if fault.Code == 718 {
					owned = false // 该端口现属于其他设备
				}
			default:
				gw, owned = nil, false // 网关不可达：下次重新发现；无法确认映射仍归我们
			}
		}
		var result Report
		if err == nil {
			result = gw.confirm(ctx, opts)
			err = result.Err
		} else {
			result.Err = err
		}
		if err != nil {
			next = retryDelay
		}
		if ctx.Err() != nil {
			return
		}
		if report != nil {
			report(result)
		}
		timer := time.NewTimer(next)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func connect(ctx context.Context, opts Options, locate locator) (*gateway, error) {
	location, err := locate(ctx, opts.Source, opts.Gateway)
	if err != nil {
		return nil, err
	}
	return describe(ctx, location)
}

// discover 发送 SSDP M-SEARCH 并返回 IGD 描述文档地址。
func discover(ctx context.Context, source, want netip.Addr) (string, error) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: source.AsSlice()})
	if err != nil {
		return "", fmt.Errorf("UPnP 发现: %w", err)
	}
	defer conn.Close()
	target, _ := net.ResolveUDPAddr("udp4", ssdpAddress)
	for _, st := range []string{"urn:schemas-upnp-org:device:InternetGatewayDevice:1", "urn:schemas-upnp-org:device:InternetGatewayDevice:2"} {
		request := "M-SEARCH * HTTP/1.1\r\nHOST: " + ssdpAddress + "\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: " + st + "\r\n\r\n"
		if _, err := conn.WriteToUDP([]byte(request), target); err != nil {
			return "", fmt.Errorf("UPnP 发现: %w", err)
		}
	}
	deadline := time.Now().Add(discoverWait)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetReadDeadline(deadline)
	buffer := make([]byte, 4096)
	for {
		n, from, err := conn.ReadFromUDPAddrPort(buffer)
		if err != nil {
			if want.IsValid() {
				return "", fmt.Errorf("未在 %s 发现 UPnP 网关，请确认路由器已开启 UPnP", want)
			}
			return "", errors.New("未发现 UPnP 网关，请确认路由器已开启 UPnP")
		}
		if location, ok := parseSSDP(buffer[:n], from.Addr().Unmap(), want); ok {
			return location, nil
		}
	}
}

// parseSSDP 从 SSDP 响应中取出 IGD 的 LOCATION。LOCATION 的主机必须就是发出该响应的
// 局域网地址（防止伪造的响应把请求引向其他主机）；指定网关时只接受该主机。
func parseSSDP(packet []byte, from, want netip.Addr) (string, bool) {
	response, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(packet)), nil)
	if err != nil {
		return "", false
	}
	_ = response.Body.Close()
	if !strings.Contains(response.Header.Get("St"), "InternetGatewayDevice") {
		return "", false
	}
	location := response.Header.Get("Location")
	u, err := url.Parse(location)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", false
	}
	host, err := netip.ParseAddr(u.Hostname())
	if err != nil || host != from || !lanIPv4(host) || (want.IsValid() && host != want) {
		return "", false
	}
	return location, true
}

func lanIPv4(addr netip.Addr) bool {
	return addr.Is4() && (addr.IsPrivate() || addr.IsLinkLocalUnicast())
}

// WAN 连接服务类型，例如 urn:schemas-upnp-org:service:WANIPConnection:1。
var wanService = regexp.MustCompile(`^urn:schemas-upnp-org:service:WAN(IP|PPP)Connection:[0-9]+$`)

type gateway struct {
	control     string
	serviceType string
	client      *http.Client
}

type deviceDescription struct {
	URLBase string `xml:"URLBase"`
	Device  device `xml:"device"`
}

type device struct {
	Services []service `xml:"serviceList>service"`
	Devices  []device  `xml:"deviceList>device"`
}

type service struct {
	ServiceType string `xml:"serviceType"`
	ControlURL  string `xml:"controlURL"`
}

func (d device) find() (service, bool) {
	for _, s := range d.Services {
		if wanService.MatchString(strings.TrimSpace(s.ServiceType)) {
			return s, true
		}
	}
	for _, child := range d.Devices {
		if s, ok := child.find(); ok {
			return s, true
		}
	}
	return service{}, false
}

func describe(ctx context.Context, location string) (*gateway, error) {
	client := &http.Client{
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	locationURL, err := url.Parse(location)
	if err != nil {
		return nil, fmt.Errorf("UPnP 设备地址无效: %w", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, location, nil)
	if err != nil {
		return nil, err
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("读取 UPnP 设备描述: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("读取 UPnP 设备描述: HTTP %d", response.StatusCode)
	}
	var desc deviceDescription
	if err := xml.NewDecoder(io.LimitReader(response.Body, requestLimit)).Decode(&desc); err != nil {
		return nil, fmt.Errorf("解析 UPnP 设备描述: %w", err)
	}
	svc, ok := desc.Device.find()
	if !ok {
		return nil, errors.New("UPnP 网关没有 WANIPConnection 或 WANPPPConnection 服务")
	}
	base := location
	if desc.URLBase != "" {
		base = desc.URLBase
	}
	baseURL, err := url.Parse(base)
	if err != nil {
		return nil, fmt.Errorf("UPnP 设备地址无效: %w", err)
	}
	controlURL, err := baseURL.Parse(strings.TrimSpace(svc.ControlURL))
	if err != nil {
		return nil, fmt.Errorf("UPnP 控制地址无效: %w", err)
	}
	// 控制地址必须与已校验的描述文档同一主机，不能借 URLBase/controlURL 指向别处。
	if (controlURL.Scheme != "http" && controlURL.Scheme != "https") || controlURL.Hostname() != locationURL.Hostname() || controlURL.User != nil {
		return nil, errors.New("UPnP 控制地址与网关不一致，已拒绝")
	}
	return &gateway{control: controlURL.String(), serviceType: strings.TrimSpace(svc.ServiceType), client: client}, nil
}

func (g *gateway) addMapping(ctx context.Context, opts Options, lease int) error {
	_, err := g.call(ctx, "AddPortMapping", [][2]string{
		{"NewRemoteHost", ""},
		{"NewExternalPort", strconv.Itoa(int(opts.Port))},
		{"NewProtocol", opts.Protocol},
		{"NewInternalPort", strconv.Itoa(int(opts.internal().Port()))},
		{"NewInternalClient", opts.internal().Addr().String()},
		{"NewEnabled", "1"},
		{"NewPortMappingDescription", opts.Description},
		{"NewLeaseDuration", strconv.Itoa(lease)},
	})
	return err
}

func (g *gateway) deleteMapping(ctx context.Context, opts Options) error {
	_, err := g.call(ctx, "DeletePortMapping", [][2]string{
		{"NewRemoteHost", ""},
		{"NewExternalPort", strconv.Itoa(int(opts.Port))},
		{"NewProtocol", opts.Protocol},
	})
	return err
}

// confirm 回读刚添加的映射并读取路由器外网地址。路由器不支持回读（401/602）时
// 只能以添加成功为准；回读到的映射缺失或指向别处则视为失败，稍后重试。
func (g *gateway) confirm(ctx context.Context, opts Options) Report {
	var report Report
	if data, err := g.call(ctx, "GetExternalIPAddress", nil); err == nil {
		var reply struct {
			IP string `xml:"Body>GetExternalIPAddressResponse>NewExternalIPAddress"`
		}
		if xml.Unmarshal(data, &reply) == nil {
			if addr, err := netip.ParseAddr(strings.TrimSpace(reply.IP)); err == nil && addr.Is4() && !addr.IsUnspecified() {
				report.ExternalIP = addr
			}
		}
	}
	data, err := g.call(ctx, "GetSpecificPortMappingEntry", [][2]string{
		{"NewRemoteHost", ""},
		{"NewExternalPort", strconv.Itoa(int(opts.Port))},
		{"NewProtocol", opts.Protocol},
	})
	var fault *soapFault
	switch {
	case errors.As(err, &fault) && (fault.Code == 401 || fault.Code == 602):
		report.Unconfirmed = true
		return report
	case errors.As(err, &fault) && fault.Code == 714:
		report.Err = errors.New("UPnP 回读失败：路由器报告添加成功，但查不到这条映射")
		return report
	case err != nil:
		// 回读请求本身失败（超时等）不推翻刚才的成功，下次续约再确认。
		report.Unconfirmed = true
		return report
	}
	var entry struct {
		Port    string `xml:"Body>GetSpecificPortMappingEntryResponse>NewInternalPort"`
		Client  string `xml:"Body>GetSpecificPortMappingEntryResponse>NewInternalClient"`
		Enabled string `xml:"Body>GetSpecificPortMappingEntryResponse>NewEnabled"`
	}
	if xml.Unmarshal(data, &entry) != nil || entry.Client == "" {
		report.Unconfirmed = true
		return report
	}
	want := opts.internal()
	got := strings.TrimSpace(entry.Client) + ":" + strings.TrimSpace(entry.Port)
	if got != want.String() {
		report.Err = fmt.Errorf("UPnP 回读不一致：路由器上这条映射指向 %s，应为 %s", got, want)
		return report
	}
	if enabled := strings.TrimSpace(entry.Enabled); enabled == "0" || strings.EqualFold(enabled, "false") {
		report.Err = errors.New("UPnP 回读：路由器上这条映射处于停用状态")
		return report
	}
	report.Confirmed = true
	return report
}

type soapFault struct {
	Code        int
	Description string
}

func (f *soapFault) Error() string {
	switch f.Code {
	case 718:
		return "UPnP 网关拒绝映射：外部端口已被其他设备占用（718）"
	case 725:
		return "UPnP 网关只支持永久映射（725）"
	}
	if f.Description != "" {
		return fmt.Sprintf("UPnP 网关返回错误 %d：%s", f.Code, f.Description)
	}
	return fmt.Sprintf("UPnP 网关返回错误 %d", f.Code)
}

func (g *gateway) call(ctx context.Context, action string, args [][2]string) ([]byte, error) {
	var body strings.Builder
	body.WriteString(`<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>`)
	fmt.Fprintf(&body, `<u:%s xmlns:u="%s">`, action, g.serviceType)
	for _, arg := range args {
		body.WriteString("<" + arg[0] + ">")
		_ = xml.EscapeText(&body, []byte(arg[1]))
		body.WriteString("</" + arg[0] + ">")
	}
	fmt.Fprintf(&body, `</u:%s></s:Body></s:Envelope>`, action)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, g.control, strings.NewReader(body.String()))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	request.Header.Set("SOAPAction", `"`+g.serviceType+"#"+action+`"`)
	response, err := g.client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("UPnP %s: %w", action, err)
	}
	defer response.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(response.Body, requestLimit))
	if response.StatusCode == http.StatusOK {
		return data, nil
	}
	var fault struct {
		Code        int    `xml:"Body>Fault>detail>UPnPError>errorCode"`
		Description string `xml:"Body>Fault>detail>UPnPError>errorDescription"`
	}
	if xml.Unmarshal(data, &fault) == nil && fault.Code != 0 {
		return nil, &soapFault{Code: fault.Code, Description: fault.Description}
	}
	return nil, fmt.Errorf("UPnP %s: HTTP %d", action, response.StatusCode)
}
