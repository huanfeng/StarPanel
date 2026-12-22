package easytier

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"
)

// 设备类型，决定生成的配置内容。
const (
	DeviceClient = "client" // 电脑或手机：只主动连接
	DeviceServer = "server" // 服务器：同时监听，可作为其他设备的入口
	DeviceSite   = "site"   // 另一处内网：共享所在网段
)

const maxDevices = 200

// Device 是为某个网络生成过配置的设备。保留记录是为了在设备离线时也不会重复分配它的虚拟 IP。
type Device struct {
	Hostname      string    `json:"hostname"`
	Kind          string    `json:"kind"`
	IPv4          string    `json:"ipv4"` // 含前缀长度；空表示自动分配
	ProxyNetworks []string  `json:"proxy_networks"`
	CreatedAt     time.Time `json:"created_at"`
}

type DeviceRequest struct {
	Hostname      string   `json:"hostname"`
	Kind          string   `json:"kind"`
	IPv4          string   `json:"ipv4"` // 空表示自动分配
	Entries       []string `json:"entries"`
	ProxyNetworks []string `json:"proxy_networks"`
}

// DeviceInfo 供「添加设备」页面预填。
type DeviceInfo struct {
	Entries []string `json:"entries"`
	IPv4    string   `json:"ipv4"` // 建议的空闲虚拟 IP；不知道虚拟网段时为空
	Devices []Device `json:"devices"`
}

// DeviceConfig 是生成的配置，含网络密钥。
type DeviceConfig struct {
	Form    Form   `json:"form"`
	TOML    string `json:"toml"`
	Compose string `json:"compose"`
}

var deviceName = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N}._-]{0,62}$`)

// networkUsage 汇总网络中已使用的虚拟 IP 与共享网段，值为占用它的主机名。
type networkUsage struct {
	subnet netip.Prefix
	ips    map[netip.Addr]string
	nets   map[netip.Prefix]string
}

func parseVirtualIP(value string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(value); err == nil {
		return p, p.Addr().Is4()
	}
	a, err := netip.ParseAddr(value)
	return netip.PrefixFrom(a, 24), err == nil && a.Is4() // EasyTier 省略前缀时按 /24 处理
}

func (m *Manager) usage(ctx context.Context, p profile, f Form) networkUsage {
	u := networkUsage{ips: map[netip.Addr]string{}, nets: map[netip.Prefix]string{}}
	add := func(hostname, ip string, networks []string) {
		if v, ok := parseVirtualIP(ip); ok {
			if !u.subnet.IsValid() && strings.Contains(ip, "/") {
				u.subnet = v.Masked()
			}
			u.ips[v.Addr()] = hostname
		}
		for _, n := range networks {
			if v, err := netip.ParsePrefix(strings.TrimSpace(n)); err == nil {
				u.nets[v.Masked()] = hostname
			}
		}
	}
	if !f.DHCP {
		if v, ok := parseVirtualIP(f.IPv4); ok {
			u.subnet = v.Masked()
		}
		add(f.Hostname, f.IPv4, nil)
	}
	add(f.Hostname, "", f.ProxyNetworks)
	// 组网没有运行时只能依据配置和已生成的记录。
	if status, err := m.Status(ctx, p.ID); err == nil {
		var routes []struct {
			Hostname string `json:"hostname"`
			IPv4     string `json:"ipv4"`
			CIDRs    string `json:"proxy_cidrs"`
		}
		_ = json.Unmarshal(status.Routes, &routes)
		for _, r := range routes {
			add(r.Hostname, r.IPv4, strings.Split(r.CIDRs, ","))
		}
	}
	for _, d := range p.Devices {
		add(d.Hostname, d.IPv4, d.ProxyNetworks)
	}
	return u
}

func (u networkUsage) free() string {
	if !u.subnet.IsValid() || u.subnet.Bits() > 30 {
		return ""
	}
	for a, i := u.subnet.Addr().Next(), 0; i < 65536 && u.subnet.Contains(a.Next()); a, i = a.Next(), i+1 { // 跳过网络地址与广播地址
		if _, used := u.ips[a]; !used {
			return netip.PrefixFrom(a, u.subnet.Bits()).String()
		}
	}
	return ""
}

func (m *Manager) Devices(ctx context.Context, id string) (DeviceInfo, error) {
	p, err := m.find(id)
	if err != nil {
		return DeviceInfo{}, err
	}
	doc, err := parseDocument(p.TOML)
	if err != nil {
		return DeviceInfo{}, err
	}
	f := doc.form()
	info := DeviceInfo{Entries: slices.Clone(p.Entries), IPv4: m.usage(ctx, p, f).free(), Devices: slices.Clone(p.Devices)}
	if len(info.Entries) == 0 {
		info.Entries = f.Peers // 本机能连上的入口，新设备通常也能用
	}
	if info.Devices == nil {
		info.Devices = []Device{}
	}
	return info, nil
}

// AddDevice 为新设备生成配置，并记录设备与入口地址。同名设备视为重新生成，覆盖原记录。
func (m *Manager) AddDevice(ctx context.Context, id string, r DeviceRequest) (DeviceConfig, error) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	p, err := m.find(id)
	if err != nil {
		return DeviceConfig{}, err
	}
	base, err := parseDocument(p.TOML)
	if err != nil {
		return DeviceConfig{}, err
	}
	own := base.form()
	if own.NetworkSecret == "" && (base["secure_mode"] != nil || base.str("credential_file") != "") {
		return DeviceConfig{}, errors.New("这个网络使用安全模式或凭据加入，需要手动编写新设备的配置")
	}
	f := Form{Hostname: r.Hostname, IPv4: r.IPv4, Peers: r.Entries, ProxyNetworks: r.ProxyNetworks, NetworkName: own.NetworkName, NetworkSecret: own.NetworkSecret}
	f.normalize()
	f.DHCP = f.IPv4 == ""
	if !deviceName.MatchString(f.Hostname) {
		return DeviceConfig{}, errors.New("设备名须为 1–63 个字符，只能使用文字、数字、点、下划线和连字符")
	}
	if f.Hostname == own.Hostname {
		return DeviceConfig{}, errors.New("设备名与本机相同，请换一个")
	}
	if len(f.Peers) == 0 {
		return DeviceConfig{}, errors.New("请填写至少一个入口地址")
	}
	switch r.Kind {
	case DeviceClient:
		f.ProxyNetworks = nil
	case DeviceServer, DeviceSite:
		f.Listeners, f.PrivateMode = []string{"tcp://0.0.0.0:11010", "udp://0.0.0.0:11010"}, true
		if r.Kind == DeviceServer {
			f.ProxyNetworks = nil
		} else if len(f.ProxyNetworks) == 0 {
			return DeviceConfig{}, errors.New("请填写这处内网的网段")
		}
	default:
		return DeviceConfig{}, errors.New("未知的设备类型")
	}
	used := m.usage(ctx, p, own)
	if f.IPv4 != "" {
		v, ok := parseVirtualIP(f.IPv4)
		if !ok {
			return DeviceConfig{}, fmt.Errorf("虚拟 IP 格式不正确: %s", f.IPv4)
		}
		if used.subnet.IsValid() && !used.subnet.Contains(v.Addr()) {
			return DeviceConfig{}, fmt.Errorf("虚拟 IP 须在 %s 内", used.subnet)
		}
		if owner, taken := used.ips[v.Addr()]; taken && owner != f.Hostname {
			return DeviceConfig{}, fmt.Errorf("虚拟 IP %s 已被 %s 使用", v.Addr(), ownerName(owner))
		}
	}
	for _, n := range f.ProxyNetworks {
		v, err := netip.ParsePrefix(n)
		if err != nil {
			return DeviceConfig{}, fmt.Errorf("网段格式不正确: %s，应形如 192.168.1.0/24", n)
		}
		if used.subnet.IsValid() && v.Overlaps(used.subnet) {
			return DeviceConfig{}, fmt.Errorf("网段 %s 与虚拟网络 %s 重叠", n, used.subnet)
		}
		for other, owner := range used.nets {
			if v.Overlaps(other) && owner != f.Hostname {
				return DeviceConfig{}, fmt.Errorf("网段 %s 与 %s 共享的 %s 重叠，需要先改掉其中一处内网的网段", n, ownerName(owner), other)
			}
		}
	}

	// 加密方式必须全网一致，从本机配置带过去。
	flags, shared := base.table("flags"), document{}
	for _, key := range []string{"enable_encryption", "encryption_algorithm"} {
		if v, ok := flags[key]; ok {
			shared[key] = v
		}
	}
	f.DisableEncryption = own.DisableEncryption
	start := ""
	if len(shared) > 0 {
		data, err := toml.Marshal(map[string]any{"flags": map[string]any(shared)})
		if err != nil {
			return DeviceConfig{}, err
		}
		start = string(data)
	}
	text, err := ApplyForm(start, f)
	if err != nil {
		return DeviceConfig{}, err
	}
	doc, err := parseDocument(text)
	if err != nil {
		return DeviceConfig{}, err
	}
	if err := doc.validate(); err != nil {
		return DeviceConfig{}, err
	}

	device := Device{Hostname: f.Hostname, Kind: r.Kind, IPv4: f.IPv4, ProxyNetworks: f.ProxyNetworks, CreatedAt: time.Now()}
	if device.ProxyNetworks == nil {
		device.ProxyNetworks = []string{}
	}
	p.Devices = slices.DeleteFunc(slices.Clone(p.Devices), func(d Device) bool { return d.Hostname == f.Hostname })
	if len(p.Devices) >= maxDevices {
		return DeviceConfig{}, fmt.Errorf("最多记录 %d 台设备，请先移除不用的", maxDevices)
	}
	p.Devices, p.Entries = append(p.Devices, device), f.Peers
	if err := m.replace(p); err != nil {
		return DeviceConfig{}, err
	}
	return DeviceConfig{Form: doc.form(), TOML: text, Compose: composeFile(text, false)}, nil
}

func ownerName(hostname string) string {
	if hostname == "" {
		return "本机"
	}
	return hostname
}

// RemoveDevice 只移除记录并释放虚拟 IP；设备仍持有网络密钥，要阻止它加入须更换密钥。
func (m *Manager) RemoveDevice(id, hostname string) error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	p, err := m.find(id)
	if err != nil {
		return err
	}
	p.Devices = slices.DeleteFunc(slices.Clone(p.Devices), func(d Device) bool { return d.Hostname == hostname })
	return m.replace(p)
}
