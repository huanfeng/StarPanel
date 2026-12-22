package easytier

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

const maxTOMLBytes = 128 << 10

// secretMask 替换展示内容中的密钥。保存时若仍含此文本则拒绝，避免把遮盖后的内容当成密钥存回。
const secretMask = "<已隐藏>"

// Form 是表单覆盖的字段；其余字段只能通过源码编辑，用表单保存时原样保留。
type Form struct {
	Hostname      string   `json:"hostname"`
	NetworkName   string   `json:"network_name"`
	NetworkSecret string   `json:"network_secret"`
	DHCP          bool     `json:"dhcp"`
	IPv4          string   `json:"ipv4"`
	Listeners     []string `json:"listeners"`
	Peers         []string `json:"peers"`
	ProxyNetworks []string `json:"proxy_networks"`
	// PortForwards 每项形如 tcp://监听地址:端口/目标虚拟IP:端口，与 easytier-core --port-forward 相同。
	PortForwards []string `json:"port_forwards"`
	NoTun        bool     `json:"no_tun"`
	PrivateMode  bool     `json:"private_mode"`

	// 以下是高级选项，零值表示使用 EasyTier 的默认行为。
	VPNListen         string   `json:"vpn_listen"` // WireGuard 客户端接入
	VPNCIDR           string   `json:"vpn_cidr"`
	Socks5            string   `json:"socks5"` // 监听地址:端口
	ManualRoutes      []string `json:"manual_routes"`
	ExitNodes         []string `json:"exit_nodes"`
	EnableExitNode    bool     `json:"enable_exit_node"`
	DevName           string   `json:"dev_name"`
	MTU               int64    `json:"mtu"`
	DefaultProtocol   string   `json:"default_protocol"`
	LatencyFirst      bool     `json:"latency_first"`
	DisableP2P        bool     `json:"disable_p2p"`
	DisableEncryption bool     `json:"disable_encryption"`
	DisableIPv6       bool     `json:"disable_ipv6"`
	EnableKCP         bool     `json:"enable_kcp"`
	EnableQUIC        bool     `json:"enable_quic"`
}

// EasyTier 2.6.4 能识别的字段。官方的 --check-config 会忽略未知字段，写错名字不会报错，因此在这里提示。
var (
	knownKeys = fieldSet(`netns hostname instance_name instance_id ipv4 ipv6 ipv6_public_addr_provider ipv6_public_addr_auto
		ipv6_public_addr_prefix dhcp network_identity listeners mapped_listeners exit_nodes peer proxy_network vpn_portal_config
		routes socks5_proxy port_forward secure_mode flags acl tcp_whitelist udp_whitelist stun_servers stun_servers_v6
		credential_file source file_logger console_logger`)
	knownFlags = fieldSet(`default_protocol dev_name enable_encryption enable_ipv6 mtu latency_first enable_exit_node no_tun
		use_smoltcp relay_network_whitelist disable_p2p relay_all_peer_rpc disable_udp_hole_punching multi_thread data_compress_algo
		bind_device enable_kcp_proxy disable_kcp_input disable_relay_kcp proxy_forward_by_system accept_dns private_mode
		enable_quic_proxy disable_quic_input disable_relay_quic quic_listen_port foreign_relay_bps_limit multi_thread_count
		enable_relay_foreign_network_kcp enable_relay_foreign_network_quic encryption_algorithm disable_sym_hole_punching tld_dns_zone
		p2p_only disable_tcp_hole_punching lazy_p2p need_p2p instance_recv_bps_limit disable_upnp disable_relay_data
		enable_udp_broadcast_relay`)
	listenerSchemes = []string{"tcp", "udp", "wg", "ws", "wss", "quic", "faketcp"}
)

func fieldSet(names string) map[string]bool {
	set := map[string]bool{}
	for _, name := range strings.Fields(names) {
		set[name] = true
	}
	return set
}

type document map[string]any

func parseDocument(text string) (document, error) {
	if len(text) > maxTOMLBytes {
		return nil, errors.New("配置过大")
	}
	doc := document{}
	if err := toml.Unmarshal([]byte(text), &doc); err != nil {
		var decodeErr *toml.DecodeError
		if errors.As(err, &decodeErr) {
			row, col := decodeErr.Position()
			// 不附带原文片段：出错的行可能就是密钥。
			return nil, fmt.Errorf("TOML 第 %d 行第 %d 列有语法错误", row, col)
		}
		return nil, errors.New("TOML 格式无效")
	}
	return doc, nil
}

func (d document) str(key string) string { s, _ := d[key].(string); return s }
func (d document) flag(key string) bool  { b, _ := d[key].(bool); return b }

// off 用于默认开启的选项：只有明确写成 false 才算关闭。
func (d document) off(key string) bool { b, ok := d[key].(bool); return ok && !b }

func (d document) table(key string) document {
	switch t := d[key].(type) {
	case map[string]any:
		return t
	case document:
		return t
	}
	return document{}
}

func (d document) strings(key string) []string {
	out := []string{}
	items, _ := d[key].([]any)
	for _, item := range items {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func (d document) tables(key string) []document {
	out := []document{}
	switch items := d[key].(type) {
	case []any:
		for _, item := range items {
			if t, ok := item.(map[string]any); ok {
				out = append(out, t)
			}
		}
	case []map[string]any:
		for _, t := range items {
			out = append(out, t)
		}
	}
	return out
}

// ParseForm 从 TOML 读出表单字段。
func ParseForm(text string) (Form, error) {
	doc, err := parseDocument(text)
	if err != nil {
		return Form{}, err
	}
	return doc.form(), nil
}

func (d document) form() Form {
	identity, flags := d.table("network_identity"), d.table("flags")
	f := Form{
		Hostname: d.str("hostname"), NetworkName: identity.str("network_name"), NetworkSecret: identity.str("network_secret"),
		DHCP: d.flag("dhcp"), IPv4: d.str("ipv4"), Listeners: d.strings("listeners"),
		Peers: []string{}, ProxyNetworks: []string{}, PortForwards: []string{},
		NoTun: flags.flag("no_tun"), PrivateMode: flags.flag("private_mode"),

		VPNListen: d.table("vpn_portal_config").str("wireguard_listen"), VPNCIDR: d.table("vpn_portal_config").str("client_cidr"),
		Socks5: strings.TrimPrefix(d.str("socks5_proxy"), "socks5://"), ManualRoutes: d.strings("routes"), ExitNodes: d.strings("exit_nodes"),
		EnableExitNode: flags.flag("enable_exit_node"), DevName: flags.str("dev_name"), DefaultProtocol: flags.str("default_protocol"),
		LatencyFirst: flags.flag("latency_first"), DisableP2P: flags.flag("disable_p2p"),
		DisableEncryption: flags.off("enable_encryption"), DisableIPv6: flags.off("enable_ipv6"),
		EnableKCP: flags.flag("enable_kcp_proxy"), EnableQUIC: flags.flag("enable_quic_proxy"),
	}
	f.MTU, _ = flags["mtu"].(int64)
	for _, p := range d.tables("peer") {
		f.Peers = append(f.Peers, p.str("uri"))
	}
	for _, p := range d.tables("proxy_network") {
		f.ProxyNetworks = append(f.ProxyNetworks, p.str("cidr"))
	}
	for _, p := range d.tables("port_forward") {
		f.PortForwards = append(f.PortForwards, p.str("proto")+"://"+p.str("bind_addr")+"/"+p.str("dst_addr"))
	}
	return f
}

// ApplyForm 把表单写回 TOML：未改动时原文返回；改动时只替换表单字段，其余字段保留，注释会丢失。
func ApplyForm(text string, f Form) (string, error) {
	doc, err := parseDocument(text)
	if err != nil {
		return "", err
	}
	f.normalize()
	current := doc.form()
	current.normalize()
	if reflect.DeepEqual(current, f) {
		return text, nil
	}
	set := func(d document, key string, value any, keep bool) {
		if keep {
			d[key] = value
		} else {
			delete(d, key)
		}
	}
	set(doc, "hostname", f.Hostname, f.Hostname != "")
	set(doc, "dhcp", f.DHCP, f.DHCP || doc["dhcp"] != nil)
	set(doc, "ipv4", f.IPv4, f.IPv4 != "")
	set(doc, "listeners", f.Listeners, len(f.Listeners) > 0 || doc["listeners"] != nil)

	identity := doc.table("network_identity")
	identity["network_name"] = f.NetworkName
	set(identity, "network_secret", f.NetworkSecret, f.NetworkSecret != "")
	doc["network_identity"] = map[string]any(identity)

	flags := doc.table("flags")
	for name, on := range map[string]bool{
		"no_tun": f.NoTun, "private_mode": f.PrivateMode, "enable_exit_node": f.EnableExitNode, "latency_first": f.LatencyFirst,
		"disable_p2p": f.DisableP2P, "enable_kcp_proxy": f.EnableKCP, "enable_quic_proxy": f.EnableQUIC,
	} {
		set(flags, name, on, on || flags[name] != nil)
	}
	for name, off := range map[string]bool{"enable_encryption": f.DisableEncryption, "enable_ipv6": f.DisableIPv6} {
		set(flags, name, !off, off || flags[name] != nil)
	}
	set(flags, "dev_name", f.DevName, f.DevName != "")
	set(flags, "default_protocol", f.DefaultProtocol, f.DefaultProtocol != "")
	set(flags, "mtu", f.MTU, f.MTU != 0)
	set(doc, "flags", map[string]any(flags), len(flags) > 0)

	vpn := doc.table("vpn_portal_config")
	set(vpn, "wireguard_listen", f.VPNListen, f.VPNListen != "")
	set(vpn, "client_cidr", f.VPNCIDR, f.VPNCIDR != "")
	set(doc, "vpn_portal_config", map[string]any(vpn), len(vpn) > 0)
	set(doc, "socks5_proxy", "socks5://"+f.Socks5, f.Socks5 != "")
	// routes 写成空列表也会关闭自动路由，因此没有内容时必须整项删除。
	set(doc, "routes", f.ManualRoutes, len(f.ManualRoutes) > 0)
	set(doc, "exit_nodes", f.ExitNodes, len(f.ExitNodes) > 0)

	// 列表项按主键沿用旧表，保留 peer_public_key、mapped_cidr 等表单未覆盖的字段。
	merge := func(key, field string, values []string) {
		old := map[string]document{}
		for _, t := range doc.tables(key) {
			old[t.str(field)] = t
		}
		items := []any{}
		for _, value := range values {
			t := old[value]
			if t == nil {
				t = document{}
			}
			t[field] = value
			items = append(items, map[string]any(t))
		}
		set(doc, key, items, len(items) > 0)
	}
	merge("peer", "uri", f.Peers)
	merge("proxy_network", "cidr", f.ProxyNetworks)
	forwards := []any{}
	for _, value := range f.PortForwards {
		proto, bind, dst, err := splitForward(value)
		if err != nil {
			return "", err
		}
		forwards = append(forwards, map[string]any{"proto": proto, "bind_addr": bind, "dst_addr": dst})
	}
	set(doc, "port_forward", forwards, len(forwards) > 0)

	out, err := toml.Marshal(map[string]any(doc))
	if err != nil {
		return "", fmt.Errorf("生成 TOML 失败: %w", err)
	}
	return string(out), nil
}

func (f *Form) normalize() {
	for _, s := range []*string{&f.Hostname, &f.NetworkName, &f.IPv4, &f.VPNListen, &f.VPNCIDR, &f.Socks5, &f.DevName, &f.DefaultProtocol} {
		*s = strings.TrimSpace(*s)
	}
	for _, list := range []*[]string{&f.Listeners, &f.Peers, &f.ProxyNetworks, &f.PortForwards, &f.ManualRoutes, &f.ExitNodes} {
		clean := []string{}
		for _, item := range *list {
			if item = strings.TrimSpace(item); item != "" && !slices.Contains(clean, item) {
				clean = append(clean, item)
			}
		}
		*list = clean
	}
}

func splitForward(value string) (proto, bind, dst string, err error) {
	proto, rest, ok := strings.Cut(value, "://")
	bind, dst, ok2 := strings.Cut(rest, "/")
	bindAddr, err1 := netip.ParseAddrPort(bind)
	dstAddr, err2 := netip.ParseAddrPort(dst)
	if !ok || !ok2 || (proto != "tcp" && proto != "udp") || err1 != nil || err2 != nil || bindAddr.Port() == 0 || dstAddr.Port() == 0 {
		return "", "", "", fmt.Errorf("端口转发格式不正确: %s，应形如 tcp://0.0.0.0:8080/10.126.126.2:80", value)
	}
	return proto, bind, dst, nil
}

// validate 检查会导致无法运行或明显写错的内容；官方校验在程序已安装时另行执行。
func (d document) validate() error {
	f := d.form()
	if f.NetworkName == "" {
		return errors.New("请填写网络名")
	}
	if strings.Contains(f.NetworkSecret, secretMask) {
		return errors.New("网络密钥是隐藏后的占位文本，请填写真实密钥")
	}
	if f.IPv4 != "" {
		if _, err := netip.ParsePrefix(f.IPv4); err != nil {
			if _, err := netip.ParseAddr(f.IPv4); err != nil {
				return fmt.Errorf("虚拟 IPv4 格式不正确: %s", f.IPv4)
			}
		}
	}
	for _, l := range f.Listeners {
		if u, err := url.Parse(l); err != nil || u.Host == "" || !slices.Contains(listenerSchemes, u.Scheme) {
			return fmt.Errorf("监听地址格式不正确: %s，应形如 tcp://0.0.0.0:11010", l)
		}
	}
	for _, p := range f.Peers {
		if u, err := url.Parse(p); err != nil || u.Scheme == "" || u.Host == "" {
			return fmt.Errorf("对等节点格式不正确: %s，应形如 tcp://example.com:11010", p)
		}
	}
	for _, c := range f.ProxyNetworks {
		prefix, err := netip.ParsePrefix(c)
		if err != nil || !prefix.Addr().Is4() {
			return fmt.Errorf("共享网段格式不正确: %s，应形如 192.168.1.0/24", c)
		}
		if prefix != prefix.Masked() {
			return fmt.Errorf("共享网段 %s 应写成 %s", c, prefix.Masked())
		}
	}
	for _, p := range f.PortForwards {
		if _, _, _, err := splitForward(p); err != nil {
			return err
		}
	}
	return f.validateAdvanced()
}

func (f Form) validateAdvanced() error {
	if (f.VPNListen == "") != (f.VPNCIDR == "") {
		return errors.New("WireGuard 接入的监听地址和客户端网段须同时填写")
	}
	if f.VPNListen != "" {
		if _, err := netip.ParseAddrPort(f.VPNListen); err != nil {
			return fmt.Errorf("WireGuard 监听地址格式不正确: %s，应形如 0.0.0.0:11013", f.VPNListen)
		}
		if _, err := netip.ParsePrefix(f.VPNCIDR); err != nil {
			return fmt.Errorf("WireGuard 客户端网段格式不正确: %s，应形如 10.14.14.0/24", f.VPNCIDR)
		}
	}
	if f.Socks5 != "" {
		if _, err := netip.ParseAddrPort(f.Socks5); err != nil {
			return fmt.Errorf("SOCKS5 监听地址格式不正确: %s，应形如 127.0.0.1:1080", f.Socks5)
		}
	}
	for _, r := range f.ManualRoutes {
		if _, err := netip.ParsePrefix(r); err != nil {
			return fmt.Errorf("手动路由格式不正确: %s，应形如 192.168.3.0/24", r)
		}
	}
	for _, n := range f.ExitNodes {
		if _, err := netip.ParseAddr(n); err != nil {
			return fmt.Errorf("出口节点须填写虚拟 IP: %s", n)
		}
	}
	if len(f.DevName) > 15 || strings.ContainsAny(f.DevName, "/ \t\r\n") {
		return errors.New("网卡名最多 15 个字符，不能含空格或斜杠")
	}
	if f.MTU != 0 && (f.MTU < 400 || f.MTU > 65535) {
		return errors.New("MTU 须在 400–65535 之间")
	}
	if f.DefaultProtocol != "" && !slices.Contains(listenerSchemes, f.DefaultProtocol) {
		return fmt.Errorf("不支持的默认协议: %s", f.DefaultProtocol)
	}
	return nil
}

// warnings 列出不影响保存、但很可能不符合预期的内容。
func (d document) warnings() []string {
	out := []string{}
	unknown := func(table document, known map[string]bool, prefix string) {
		names := []string{}
		for name := range table {
			if !known[name] {
				names = append(names, name)
			}
		}
		slices.Sort(names)
		for _, name := range names {
			switch prefix + name {
			case "rpc_portal", "rpc_portal_whitelist":
				out = append(out, name+" 写在配置文件里不生效。由 StarPanel 运行时管理端口固定只监听本机；自行运行时须用命令行参数，否则会监听所有网卡。")
			case "flags.foreign_network_whitelist":
				out = append(out, "flags.foreign_network_whitelist 不生效，现在的名称是 relay_network_whitelist。")
			default:
				out = append(out, prefix+name+" 不是可识别的字段，会被 EasyTier 忽略，请检查拼写。")
			}
		}
	}
	unknown(d, knownKeys, "")
	unknown(d.table("flags"), knownFlags, "flags.")
	f := d.form()
	if f.NetworkSecret == "" && d["secure_mode"] == nil && d.str("credential_file") == "" {
		out = append(out, "没有设置网络密钥，知道网络名的人都可以加入。")
	}
	if len(f.Peers) == 0 && len(f.Listeners) == 0 {
		out = append(out, "既没有对等节点也没有监听地址，无法和其他节点建立连接。")
	}
	if f.DHCP && f.IPv4 != "" {
		out = append(out, "同时设置了自动分配和固定虚拟 IP，以自动分配为准。")
	}
	if !f.PrivateMode && len(f.Listeners) > 0 && !d.table("flags").has("relay_network_whitelist") {
		out = append(out, "未开启私有模式：如果监听端口可从公网访问，其他网络的节点可以借用本机中转流量。")
	}
	return out
}

func (d document) has(key string) bool { _, ok := d[key]; return ok }

// secrets 收集配置中的敏感值，用于遮盖日志与展示内容。
func (d document) secrets() []string {
	out := []string{}
	var walk func(any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			for key, value := range t {
				if s, ok := value.(string); ok && s != "" && isSecretKey(key) {
					out = append(out, s)
				}
				walk(value)
			}
		case []any:
			for _, item := range t {
				walk(item)
			}
		}
	}
	walk(map[string]any(d))
	slices.SortFunc(out, func(a, b string) int { return len(b) - len(a) })
	return slices.Compact(out)
}

func isSecretKey(key string) bool {
	return key == "network_secret" || key == "group_secret" || strings.HasSuffix(key, "private_key")
}

// maskTOML 遮盖密钥的值。逐行替换以保留注释和排版；多行字符串等无法逐行处理的写法改为重新生成。
func maskTOML(text string) string {
	doc, err := parseDocument(text)
	if err != nil {
		return ""
	}
	secrets := doc.secrets()
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		key, _, ok := strings.Cut(line, "=")
		if ok && isSecretKey(strings.Trim(strings.TrimSpace(key), `"'`)) {
			lines[i] = strings.TrimRight(key, " ") + ` = "` + secretMask + `"`
		}
	}
	masked := strings.Join(lines, "\n")
	if check, err := parseDocument(masked); err == nil && !containsAny(masked, secrets) && len(check) == len(doc) {
		return masked
	}
	doc.mask()
	out, err := toml.Marshal(map[string]any(doc))
	if err != nil {
		return ""
	}
	return string(out)
}

func (d document) mask() {
	var walk func(any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			for key, value := range t {
				if _, ok := value.(string); ok && isSecretKey(key) {
					t[key] = secretMask
				} else {
					walk(value)
				}
			}
		case []any:
			for _, item := range t {
				walk(item)
			}
		}
	}
	walk(map[string]any(d))
}

func containsAny(text string, values []string) bool {
	return slices.ContainsFunc(values, func(v string) bool { return strings.Contains(text, v) })
}
