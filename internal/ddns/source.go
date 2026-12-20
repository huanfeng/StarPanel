package ddns

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// NetInterface 是 IP 来源所需的最小网卡信息。Addresses 可以是 "ip" 或 "ip/前缀"。
type NetInterface struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses"`
	// Flags 标出不宜发布的 IPv6 地址：temporary（隐私扩展临时地址）、deprecated（已弃用）、
	// tentative（重复地址检测中）、dadfailed（地址冲突）。目前只在 Linux 上读取。
	Flags map[string]string `json:"flags,omitempty"`
	// Candidates 是各协议族可发布的公网地址，按选择顺序排列（界面据此显示序号）。
	Candidates map[string][]Candidate `json:"candidates,omitempty"`
}

// Candidate 是网卡上一个可发布的公网地址。
type Candidate struct {
	Address string `json:"address"`
	Flag    string `json:"flag,omitempty"`
}

// addrRank 决定同一网卡多个地址的优先级：稳定地址优先，其次临时地址，最后已弃用地址；
// 检测中或冲突的地址不可用（返回 -1）。
func addrRank(flag string) int {
	switch flag {
	case "":
		return 0
	case "temporary":
		return 1
	case "deprecated":
		return 2
	default:
		return -1
	}
}

// candidates 返回网卡上某协议族的公网地址，按优先级、再按地址数值排序，
// 使同样的地址集合每次都得到同样的顺序，不受系统列出顺序影响。
func (i NetInterface) candidates(version string) []Candidate {
	type ranked struct {
		addr netip.Addr
		flag string
		rank int
	}
	var list []ranked
	for _, text := range i.Addresses {
		addr, err := parseIPText(text)
		if err != nil || !usableIP(addr, version) || slices.ContainsFunc(list, func(r ranked) bool { return r.addr == addr }) {
			continue
		}
		flag := i.Flags[addr.String()]
		if rank := addrRank(flag); rank >= 0 {
			list = append(list, ranked{addr, flag, rank})
		}
	}
	slices.SortStableFunc(list, func(a, b ranked) int {
		if a.rank != b.rank {
			return a.rank - b.rank
		}
		return a.addr.Compare(b.addr)
	})
	result := make([]Candidate, len(list))
	for n, r := range list {
		result[n] = Candidate{r.addr.String(), r.flag}
	}
	return result
}

// ipv6Flags 读取 Linux 的 /proc/net/if_inet6，返回 网卡 → 地址 → 标志。其他系统返回 nil。
// 每行格式：地址(32 位十六进制) 网卡序号 前缀长度 范围 标志 网卡名。
func ipv6Flags() map[string]map[string]string {
	data, err := os.ReadFile("/proc/net/if_inet6")
	if err != nil {
		return nil
	}
	return parseIfInet6(string(data))
}

func parseIfInet6(data string) map[string]map[string]string {
	result := map[string]map[string]string{}
	for _, line := range strings.Split(data, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 6 || len(fields[0]) != 32 {
			continue
		}
		raw, err1 := hex.DecodeString(fields[0])
		bits, err2 := strconv.ParseUint(fields[4], 16, 32)
		if err1 != nil || err2 != nil {
			continue
		}
		flag := ""
		switch {
		case bits&0x08 != 0:
			flag = "dadfailed"
		case bits&0x40 != 0:
			flag = "tentative"
		case bits&0x20 != 0:
			flag = "deprecated"
		case bits&0x01 != 0:
			flag = "temporary"
		}
		if flag == "" {
			continue
		}
		if result[fields[5]] == nil {
			result[fields[5]] = map[string]string{}
		}
		result[fields[5]][netip.AddrFrom16([16]byte(raw)).String()] = flag
	}
	return result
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
	flags := ipv6Flags()
	all, _ := net.Interfaces()
	for _, iface := range all {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		item := NetInterface{Name: iface.Name, Flags: flags[iface.Name]}
		for _, addr := range addrs {
			if prefix, err := netip.ParsePrefix(addr.String()); err == nil {
				item.Addresses = append(item.Addresses, prefix.Addr().String())
			}
		}
		if len(item.Addresses) != 0 {
			item.Candidates = map[string][]Candidate{"ipv4": item.candidates("ipv4"), "ipv6": item.candidates("ipv6")}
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

// resolution 是一次 IP 检测的结果。Failures 与 Used 仅在 HTTP 来源时有值：
// Failures 为本次在成功前（或全部）失败的查询地址，Used 为最终采用的地址。
type resolution struct {
	Addr     netip.Addr
	Failures []sourceFailure
	Used     string
}

func (r sourceResolver) resolve(ctx context.Context, src Source, version string) (resolution, error) {
	switch src.Type {
	case "interface":
		addr, err := r.fromInterface(src, version)
		return resolution{Addr: addr}, err
	case "rule":
		addr, err := r.fromRule(src.RuleID, version)
		return resolution{Addr: addr}, err
	default:
		urls := src.HTTPURLs
		if len(urls) == 0 {
			urls = DefaultHTTPURLs(version)
		}
		addr, failures, used, err := r.fromHTTP(ctx, urls, version)
		return resolution{Addr: addr, Failures: failures, Used: used}, err
	}
}

func familyName(version string) string {
	if version == "ipv6" {
		return "IPv6"
	}
	return "IPv4"
}

func (r sourceResolver) fromInterface(src Source, version string) (netip.Addr, error) {
	if r.interfaces == nil {
		return netip.Addr{}, errors.New("无法读取本机网卡")
	}
	name := src.Interface
	for _, iface := range r.interfaces() {
		if iface.Name != name {
			continue
		}
		list := iface.candidates(version)
		if len(list) == 0 {
			return netip.Addr{}, fmt.Errorf("网卡 %s 没有可用的公网 %s 地址", name, familyName(version))
		}
		switch src.Pick {
		case "index":
			if src.Index > len(list) {
				return netip.Addr{}, fmt.Errorf("网卡 %s 只有 %d 个公网 %s 地址，没有第 %d 个", name, len(list), familyName(version), src.Index)
			}
			return netip.MustParseAddr(list[src.Index-1].Address), nil
		case "match":
			patterns := matchPatterns(src.Match, version)
			if len(patterns) == 0 {
				// 同时更新 IPv4 和 IPv6 的任务可能只为一个协议族写了匹配规则，另一个按智能选择
				break
			}
			for _, c := range list {
				addr := netip.MustParseAddr(c.Address)
				if slices.ContainsFunc(patterns, func(p addrPattern) bool { return p.matches(addr) }) {
					return addr, nil
				}
			}
			return netip.Addr{}, fmt.Errorf("网卡 %s 没有与 %s 匹配的公网 %s 地址", name, strings.Join(src.Match, "、"), familyName(version))
		}
		return netip.MustParseAddr(list[0].Address), nil
	}
	return netip.Addr{}, fmt.Errorf("本机不存在网卡 %q", name)
}

// addrPattern 是一条地址匹配规则：网段（CIDR 或单个地址），或 IPv6 接口 ID（后 64 位，如 ::1234）。
type addrPattern struct {
	prefix netip.Prefix
	suffix bool
}

func parsePattern(text string) (addrPattern, error) {
	text = strings.TrimSpace(text)
	if prefix, err := netip.ParsePrefix(text); err == nil && prefix.Addr().Zone() == "" {
		return addrPattern{prefix: prefix.Masked()}, nil
	}
	addr, err := netip.ParseAddr(text)
	if err != nil || addr.Zone() != "" || addr.IsUnspecified() {
		return addrPattern{}, fmt.Errorf("无效的地址匹配规则 %q：请填写网段（如 2001:db8::/32）、地址或 IPv6 接口 ID（如 ::1234）", text)
	}
	addr = addr.Unmap()
	raw := addr.As16()
	if addr.Is6() && [8]byte(raw[:8]) == [8]byte{} {
		return addrPattern{prefix: netip.PrefixFrom(addr, 128), suffix: true}, nil
	}
	return addrPattern{prefix: netip.PrefixFrom(addr, addr.BitLen())}, nil
}

func (p addrPattern) family() string {
	if p.prefix.Addr().Is4() {
		return "ipv4"
	}
	return "ipv6"
}

func (p addrPattern) matches(addr netip.Addr) bool {
	if !p.suffix {
		return p.prefix.Contains(addr)
	}
	want, got := p.prefix.Addr().As16(), addr.As16()
	return addr.Is6() && [8]byte(want[8:]) == [8]byte(got[8:])
}

// matchPatterns 返回适用于该协议族的匹配规则；规则已在保存时校验过。
func matchPatterns(texts []string, version string) []addrPattern {
	var result []addrPattern
	for _, text := range texts {
		if p, err := parsePattern(text); err == nil && p.family() == version {
			result = append(result, p)
		}
	}
	return result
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

// sourceFailure 是某个 HTTP 查询地址的失败原因。
type sourceFailure struct {
	URL string
	Err error
}

// fromHTTP 按顺序查询，第一个返回合法公网地址的即采用。外部服务不受我们控制，
// 格式可能变化或临时不可用，所以不比较各家结果，只把失败的地址交给调用方记录警告。
func (r sourceResolver) fromHTTP(ctx context.Context, urls []string, version string) (netip.Addr, []sourceFailure, string, error) {
	var failures []sourceFailure
	for _, u := range urls {
		text, err := r.fetch(ctx, u, version)
		if ctx.Err() != nil {
			return netip.Addr{}, failures, "", ctx.Err()
		}
		if err == nil {
			addr, parseErr := parseIPText(text)
			if parseErr == nil && usableIP(addr, version) {
				return addr, failures, u, nil
			}
			err = fmt.Errorf("返回的不是可用的公网 %s 地址", familyName(version))
		}
		failures = append(failures, sourceFailure{URL: u, Err: err})
	}
	if len(failures) == 0 {
		return netip.Addr{}, nil, "", errors.New("没有可用的 IP 查询地址")
	}
	return netip.Addr{}, failures, "", fmt.Errorf("全部 %d 个 IP 查询地址均失败，最后一个: %w", len(failures), failures[len(failures)-1].Err)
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

// PublicIP 按内置的查询地址列表获取本机出口的公网 IP（网络诊断用），返回采用的查询地址。
func PublicIP(ctx context.Context, version string) (netip.Addr, string, error) {
	r := sourceResolver{fetch: newHTTPFetcher(nil)}
	addr, _, used, err := r.fromHTTP(ctx, DefaultHTTPURLs(version), version)
	return addr, used, err
}
