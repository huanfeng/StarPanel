package ddns

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// NetInterface 是 IP 来源所需的最小网卡信息。Addresses 可以是 "ip" 或 "ip/前缀"。
type NetInterface struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses"`
}

// RuleEndpoint 是一条 STUN 规则当前的公网映射。Address 为 "ip:port"。
type RuleEndpoint struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Address  string `json:"address"`
	Verified bool   `json:"verified"`
	// Probed 表示规则配置了公网探针。配了探针的规则只在验证通过后才被采用；
	// 未配探针的规则与 Lucky 一样直接信任 STUN 返回的映射。
	Probed bool `json:"probed"`
}

// SystemInterfaces 列出本机已启用网卡的 IPv4 与 IPv6 地址。
func SystemInterfaces() []NetInterface {
	result := make([]NetInterface, 0)
	all, _ := net.Interfaces()
	for _, iface := range all {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		item := NetInterface{Name: iface.Name}
		for _, addr := range addrs {
			if prefix, err := netip.ParsePrefix(addr.String()); err == nil {
				item.Addresses = append(item.Addresses, prefix.Addr().String())
			}
		}
		if len(item.Addresses) != 0 {
			result = append(result, item)
		}
	}
	return result
}

var carrierRange = netip.MustParsePrefix("100.64.0.0/10")

// usableIP 判断地址是否是适合发布到公共 DNS 的全局单播地址。
func usableIP(addr netip.Addr, version string) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	if (version == "ipv4") != addr.Is4() {
		return false
	}
	return addr.IsGlobalUnicast() && !addr.IsPrivate() && !addr.IsLoopback() &&
		!addr.IsLinkLocalUnicast() && !addr.IsMulticast() && !carrierRange.Contains(addr)
}

func parseIPText(text string) (netip.Addr, error) {
	text = strings.TrimSpace(text)
	if addr, err := netip.ParseAddr(text); err == nil {
		return addr.Unmap(), nil
	}
	if prefix, err := netip.ParsePrefix(text); err == nil {
		return prefix.Addr().Unmap(), nil
	}
	return netip.Addr{}, errors.New("不是有效的 IP 地址")
}

type sourceResolver struct {
	rules      func() []RuleEndpoint
	interfaces func() []NetInterface
	// fetch 返回 url 对应的响应文本；version 用于选择 IP 协议族。
	fetch func(ctx context.Context, url, version string) (string, error)
}

func (r sourceResolver) resolve(ctx context.Context, src Source, version string) (netip.Addr, error) {
	switch src.Type {
	case "interface":
		return r.fromInterface(src.Interface, version)
	case "rule":
		return r.fromRule(src.RuleID, version)
	default:
		urls := src.HTTPURLs
		if len(urls) == 0 {
			urls = defaultHTTPURLs
		}
		return r.fromHTTP(ctx, urls, version)
	}
}

func familyName(version string) string {
	if version == "ipv6" {
		return "IPv6"
	}
	return "IPv4"
}

func (r sourceResolver) fromInterface(name, version string) (netip.Addr, error) {
	if r.interfaces == nil {
		return netip.Addr{}, errors.New("无法读取本机网卡")
	}
	for _, iface := range r.interfaces() {
		if iface.Name != name {
			continue
		}
		for _, text := range iface.Addresses {
			if addr, err := parseIPText(text); err == nil && usableIP(addr, version) {
				return addr, nil
			}
		}
		return netip.Addr{}, fmt.Errorf("网卡 %s 没有可用的公网 %s 地址", name, familyName(version))
	}
	return netip.Addr{}, fmt.Errorf("本机不存在网卡 %q", name)
}

// port 返回规则来源当前的映射端口；其它来源没有端口，返回 0。
func (r sourceResolver) port(src Source) uint16 {
	if src.Type != "rule" || r.rules == nil {
		return 0
	}
	for _, rule := range r.rules() {
		if rule.ID == src.RuleID {
			if endpoint, err := netip.ParseAddrPort(rule.Address); err == nil {
				return endpoint.Port()
			}
		}
	}
	return 0
}

func (r sourceResolver) fromRule(id, version string) (netip.Addr, error) {
	if version != "ipv4" {
		return netip.Addr{}, errors.New("规则来源仅支持 IPv4")
	}
	if r.rules == nil {
		return netip.Addr{}, errors.New("无法读取规则")
	}
	for _, rule := range r.rules() {
		if rule.ID != id {
			continue
		}
		if rule.Probed && !rule.Verified {
			return netip.Addr{}, fmt.Errorf("规则 %q 尚未通过公网验证，暂不更新", rule.Name)
		}
		endpoint, err := netip.ParseAddrPort(rule.Address)
		if err != nil || !usableIP(endpoint.Addr(), version) {
			return netip.Addr{}, fmt.Errorf("规则 %q 没有可用的公网 IPv4 映射", rule.Name)
		}
		return endpoint.Addr().Unmap(), nil
	}
	return netip.Addr{}, errors.New("所选规则不存在")
}

// fromHTTP 并发查询全部地址，需有严格多数（按配置的地址总数计）返回同一个合法 IP。
func (r sourceResolver) fromHTTP(ctx context.Context, urls []string, version string) (netip.Addr, error) {
	type answer struct {
		addr netip.Addr
		err  error
	}
	answers := make([]answer, len(urls))
	var wg sync.WaitGroup
	for i, u := range urls {
		wg.Add(1)
		go func() {
			defer wg.Done()
			text, err := r.fetch(ctx, u, version)
			if err != nil {
				answers[i].err = err
				return
			}
			addr, err := parseIPText(text)
			if err != nil || !usableIP(addr, version) {
				answers[i].err = fmt.Errorf("返回的不是可用的公网 %s 地址", familyName(version))
				return
			}
			answers[i].addr = addr
		}()
	}
	wg.Wait()
	counts := make(map[netip.Addr]int)
	var firstErr error
	for _, a := range answers {
		if a.err != nil {
			if firstErr == nil {
				firstErr = a.err
			}
			continue
		}
		counts[a.addr]++
	}
	for addr, n := range counts {
		if n*2 > len(urls) {
			return addr, nil
		}
	}
	if err := ctx.Err(); err != nil {
		return netip.Addr{}, err
	}
	if len(counts) == 0 && firstErr != nil {
		return netip.Addr{}, fmt.Errorf("所有 IP 查询来源均失败: %w", firstErr)
	}
	return netip.Addr{}, fmt.Errorf("IP 查询来源结果不一致或有效结果不足（%d 个来源）", len(urls))
}

// newHTTPFetcher 返回按 IP 协议族拨号的文本获取函数。client 非空时直接使用（测试注入）。
func newHTTPFetcher(client *http.Client) func(context.Context, string, string) (string, error) {
	family := func(network string) *http.Client {
		if client != nil {
			return client
		}
		dialer := &net.Dialer{Timeout: 8 * time.Second}
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.DisableKeepAlives = true
		transport.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		}
		return &http.Client{Transport: transport, Timeout: 10 * time.Second}
	}
	v4, v6 := family("tcp4"), family("tcp6")
	return func(ctx context.Context, url, version string) (string, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return "", errors.New("无法创建 IP 查询请求")
		}
		req.Header.Set("User-Agent", "curl/8")
		c := v4
		if version == "ipv6" {
			c = v6
		}
		res, err := c.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			// 底层错误含完整 URL，仅保留类别。
			return "", errors.New("IP 查询请求失败")
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return "", fmt.Errorf("IP 查询返回 HTTP %d", res.StatusCode)
		}
		data, err := io.ReadAll(io.LimitReader(res.Body, 512))
		if err != nil {
			return "", errors.New("读取 IP 查询响应失败")
		}
		return string(data), nil
	}
}
