//go:build linux

package easytier

import (
	"context"
	"strings"
	"testing"
)

func TestAdvancedFormRoundTrip(t *testing.T) {
	want := Form{
		NetworkName: "n", Listeners: []string{}, Peers: []string{}, ProxyNetworks: []string{}, PortForwards: []string{},
		VPNListen: "0.0.0.0:11013", VPNCIDR: "10.14.14.0/24", Socks5: "127.0.0.1:1080", ManualRoutes: []string{"192.168.3.0/24"},
		ExitNodes: []string{"10.1.1.1"}, EnableExitNode: true, DevName: "et0", MTU: 1300, DefaultProtocol: "udp", LatencyFirst: true,
		DisableP2P: true, DisableEncryption: true, DisableIPv6: true, EnableKCP: true, EnableQUIC: true,
	}
	text, err := ApplyForm("", want)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := parseDocument(text)
	if err != nil || doc.validate() != nil || len(doc.warnings()) != 2 { // 只有「没有密钥」和「无法建立连接」两条
		t.Fatalf("doc = %s, err = %v, warnings = %v", text, err, doc.warnings())
	}
	got := doc.form()
	again, err := ApplyForm(text, got)
	if err != nil || again != text {
		t.Fatalf("往返后应不变: %v\n%s", err, again)
	}
	got.VPNListen, got.VPNCIDR, got.Socks5, got.ManualRoutes, got.DisableEncryption, got.MTU = "", "", "", nil, false, 0
	if text, err = ApplyForm(text, got); err != nil {
		t.Fatal(err)
	}
	// routes = [] 会关闭自动路由，清空时必须删除
	for _, gone := range []string{"vpn_portal", "socks5", "routes", "mtu", "enable_encryption = false"} {
		if strings.Contains(text, gone) {
			t.Errorf("清空后仍有 %s:\n%s", gone, text)
		}
	}
	for name, change := range map[string]func(*Form){
		"只填监听": func(f *Form) { f.VPNListen = "0.0.0.0:1" }, "SOCKS5": func(f *Form) { f.Socks5 = "1080" },
		"路由": func(f *Form) { f.ManualRoutes = []string{"x"} }, "出口": func(f *Form) { f.ExitNodes = []string{"home"} },
		"网卡名": func(f *Form) { f.DevName = "a/b" }, "MTU": func(f *Form) { f.MTU = 10 }, "协议": func(f *Form) { f.DefaultProtocol = "ftp" },
	} {
		f := Form{NetworkName: "n"}
		change(&f)
		text, _ := ApplyForm("", f)
		if doc, _ := parseDocument(text); doc.validate() == nil {
			t.Errorf("%s: 应当拒绝", name)
		}
	}
}

func TestAddDevice(t *testing.T) {
	m := openTest(t, "")
	ctx := context.Background()
	v, err := m.Create(ctx, "a", `hostname = "office"
ipv4 = "10.126.126.1/24"
[network_identity]
network_name = "demo"
network_secret = "topsecret"
[[peer]]
uri = "tcp://home.example.com:11010"
[[proxy_network]]
cidr = "192.168.1.0/24"
[flags]
encryption_algorithm = "chacha20"
dev_name = "tun0"
`)
	if err != nil {
		t.Fatal(err)
	}
	info, err := m.Devices(ctx, v.ID)
	if err != nil || info.IPv4 != "10.126.126.2/24" || len(info.Entries) != 1 {
		t.Fatalf("info = %+v, err = %v", info, err)
	}
	entry := []string{"tcp://entry.example.com:11010"}
	laptop := DeviceRequest{Hostname: "laptop", Kind: DeviceClient, IPv4: info.IPv4, Entries: entry, ProxyNetworks: []string{"192.168.1.0/24"}}
	c, err := m.AddDevice(ctx, v.ID, laptop)
	if err != nil {
		t.Fatal(err)
	}
	if c.Form.NetworkSecret != "topsecret" || c.Form.Peers[0] != entry[0] || len(c.Form.ProxyNetworks) != 0 || len(c.Form.Listeners) != 0 ||
		!strings.Contains(c.TOML, "chacha20") || strings.Contains(c.TOML, "tun0") || !strings.Contains(c.Compose, "topsecret") {
		t.Fatalf("config = %s", c.TOML)
	}
	// 离线设备的 IP 不会再次分配，入口地址会记住
	if info, _ = m.Devices(ctx, v.ID); info.IPv4 != "10.126.126.3/24" || info.Entries[0] != entry[0] || len(info.Devices) != 1 {
		t.Fatalf("info = %+v", info)
	}
	if _, err := m.AddDevice(ctx, v.ID, laptop); err != nil {
		t.Fatalf("同名设备应可重新生成: %v", err)
	}
	for name, r := range map[string]DeviceRequest{
		"IP 被占用":  {Hostname: "x", Kind: DeviceClient, IPv4: "10.126.126.2/24", Entries: entry},
		"本机 IP":   {Hostname: "x", Kind: DeviceClient, IPv4: "10.126.126.1/24", Entries: entry},
		"不在虚拟网段":  {Hostname: "x", Kind: DeviceClient, IPv4: "10.1.1.2/24", Entries: entry},
		"没有入口":    {Hostname: "x", Kind: DeviceClient},
		"与本机同名":   {Hostname: "office", Kind: DeviceClient, Entries: entry},
		"没填网段":    {Hostname: "x", Kind: DeviceSite, Entries: entry},
		"网段重叠":    {Hostname: "x", Kind: DeviceSite, Entries: entry, ProxyNetworks: []string{"192.168.0.0/16"}},
		"与虚拟网段重叠": {Hostname: "x", Kind: DeviceSite, Entries: entry, ProxyNetworks: []string{"10.126.0.0/16"}},
	} {
		if _, err := m.AddDevice(ctx, v.ID, r); err == nil {
			t.Errorf("%s: 应当拒绝", name)
		}
	}
	if c, err = m.AddDevice(ctx, v.ID, DeviceRequest{Hostname: "home", Kind: DeviceSite, Entries: entry, ProxyNetworks: []string{"192.168.3.0/24"}}); err != nil || !c.Form.DHCP || !c.Form.PrivateMode || len(c.Form.Listeners) != 2 {
		t.Fatalf("site = %+v, err = %v", c.Form, err)
	}
	if err := m.RemoveDevice(v.ID, "laptop"); err != nil {
		t.Fatal(err)
	}
	if info, _ = m.Devices(ctx, v.ID); info.IPv4 != "10.126.126.2/24" || len(info.Devices) != 1 {
		t.Fatalf("info = %+v", info)
	}
	// 生成设备不改动本机配置，也不影响正在编辑的版本
	if got, err := m.Update(ctx, v.ID, v.Rev, "改名", strings.Replace(noTunConfig, "demo", "x", 1)); err != nil || got.Rev != v.Rev+1 {
		t.Fatalf("got = %+v, err = %v", got, err)
	}
	if info, _ = m.Devices(ctx, v.ID); len(info.Devices) != 1 {
		t.Fatal("修改配置不应丢失设备记录")
	}
}
