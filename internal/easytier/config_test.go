package easytier

import (
	"strings"
	"testing"
)

const sample = `# 说明
hostname = "office"
dhcp = true
listeners = ["tcp://0.0.0.0:11010"]
rpc_portal = "127.0.0.1:15888"

[network_identity]
network_name = "demo"
network_secret = "s3cret-value" # 备注

[[peer]]
uri = "tcp://a.example.com:11010"
peer_public_key = "keep-me"

[[proxy_network]]
cidr = "192.168.1.0/24"
mapped_cidr = "10.1.1.0/24"

[vpn_portal_config]
client_cidr = "10.20.0.0/24"
wireguard_listen = "[::]:11011"

[flags]
mtu = 1380
foreign_network_whitelist = "*"
`

func TestFormKeepsUntouchedFields(t *testing.T) {
	form, err := ParseForm(sample)
	if err != nil {
		t.Fatal(err)
	}
	if form.NetworkName != "demo" || !form.DHCP || len(form.Peers) != 1 || form.ProxyNetworks[0] != "192.168.1.0/24" {
		t.Fatalf("form = %+v", form)
	}
	if same, err := ApplyForm(sample, form); err != nil || same != sample {
		t.Fatalf("未改动时应返回原文: %v", err)
	}
	form.Peers = append(form.Peers, "udp://b.example.com:11010")
	form.NoTun = true
	form.PortForwards = []string{"tcp://127.0.0.1:8080/10.126.126.2:80"}
	out, err := ApplyForm(sample, form)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := parseDocument(out)
	if err != nil {
		t.Fatalf("生成的 TOML 无效: %v\n%s", err, out)
	}
	if got := doc.form(); len(got.Peers) != 2 || !got.NoTun || len(got.PortForwards) != 1 || got.NetworkSecret != "s3cret-value" {
		t.Fatalf("form = %+v", got)
	}
	for _, want := range []string{"keep-me", "10.1.1.0/24", "client_cidr", "mtu = 1380"} {
		if !strings.Contains(out, want) {
			t.Errorf("丢失了 %s:\n%s", want, out)
		}
	}
	form.Peers, form.PortForwards = nil, nil
	if out, err = ApplyForm(out, form); err != nil || strings.Contains(out, "[[peer]]") || strings.Contains(out, "port_forward") {
		t.Fatalf("清空列表后仍有残留: %v\n%s", err, out)
	}
}

func TestFormFromEmptyDocument(t *testing.T) {
	out, err := ApplyForm("", Form{NetworkName: "n", NetworkSecret: `a"b\c$d`, DHCP: true, Peers: []string{" tcp://a.example.com:1 ", ""}})
	if err != nil {
		t.Fatal(err)
	}
	form, err := ParseForm(out)
	if err != nil || form.NetworkSecret != `a"b\c$d` || len(form.Peers) != 1 {
		t.Fatalf("form = %+v, err = %v", form, err)
	}
}

func TestMaskHidesEverySecretForm(t *testing.T) {
	masked := maskTOML(sample)
	if strings.Contains(masked, "s3cret-value") || !strings.Contains(masked, "# 说明") || !strings.Contains(masked, "keep-me") {
		t.Fatalf("masked = %s", masked)
	}
	for name, text := range map[string]string{
		"多行":   "[network_identity]\nnetwork_name='n'\nnetwork_secret = \"\"\"\ntop\nsecret\"\"\"\n",
		"内联表":  `network_identity = { network_name = "n", network_secret = "topsecret" }`,
		"点号键":  "network_identity.network_name = 'n'\nnetwork_identity.network_secret = 'topsecret'\n",
		"引号键":  "[network_identity]\nnetwork_name='n'\n\"network_secret\" = 'topsecret'\n",
		"注释重复": "# 旧密钥 topsecret\n[network_identity]\nnetwork_name='n'\nnetwork_secret='topsecret'\n",
		"私钥":   "[network_identity]\nnetwork_name='n'\n[secure_mode]\nlocal_private_key='topsecret'\n",
	} {
		if got := maskTOML(text); got == "" || strings.Contains(got, "secret\"\"\"") || strings.Contains(got, "topsecret") {
			t.Errorf("%s: 未遮盖: %s", name, got)
		}
	}
	doc, _ := parseDocument(masked)
	if err := doc.validate(); err == nil {
		t.Error("遮盖后的内容不应能保存")
	}
}

func TestValidateAndWarnings(t *testing.T) {
	doc, _ := parseDocument(sample)
	if err := doc.validate(); err != nil {
		t.Fatal(err)
	}
	warnings := strings.Join(doc.warnings(), "\n")
	for _, want := range []string{"rpc_portal", "relay_network_whitelist", "私有模式"} {
		if !strings.Contains(warnings, want) {
			t.Errorf("缺少提示 %s: %s", want, warnings)
		}
	}
	base := Form{NetworkName: "n"}
	for name, change := range map[string]func(*Form){
		"缺网络名": func(f *Form) { f.NetworkName = "" },
		"监听":   func(f *Form) { f.Listeners = []string{"11010"} },
		"节点":   func(f *Form) { f.Peers = []string{"example.com"} },
		"网段":   func(f *Form) { f.ProxyNetworks = []string{"192.168.1.5/24"} },
		"虚拟IP": func(f *Form) { f.IPv4 = "10.0.0" },
	} {
		f := base
		change(&f)
		text, err := ApplyForm("", f)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		doc, _ := parseDocument(text)
		if doc.validate() == nil {
			t.Errorf("%s: 应当拒绝", name)
		}
	}
	if _, err := ApplyForm("", Form{NetworkName: "n", PortForwards: []string{"tcp://1.1.1.1/2.2.2.2:1"}}); err == nil {
		t.Error("端口转发缺少端口应当拒绝")
	}
	if _, err := parseDocument("network_secret = \"topsecret"); err == nil || strings.Contains(err.Error(), "topsecret") {
		t.Errorf("语法错误不应带出原文: %v", err)
	}
}

func TestComposeExport(t *testing.T) {
	hidden, err := exportConfig(sample, "compose", false)
	if err != nil || strings.Contains(hidden.Content, "s3cret-value") {
		t.Fatalf("隐藏密钥的导出不应含密钥: %v", err)
	}
	full, err := exportConfig(strings.Replace(sample, "s3cret-value", "a$b", 1), "compose", true)
	if err != nil || !strings.Contains(full.Content, "a$$b") || !strings.Contains(full.Content, "NET_ADMIN") || strings.Contains(full.Content, "privileged") {
		t.Fatalf("compose = %s, err = %v", full.Content, err)
	}
	if _, err := exportConfig(sample, "ini", true); err == nil {
		t.Error("未知格式应当拒绝")
	}
}
