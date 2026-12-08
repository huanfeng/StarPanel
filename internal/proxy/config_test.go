package proxy

import (
	"encoding/json"
	"net"
	"os"
	"runtime"
	"strings"
	"testing"
)

func TestSiteNormalize(t *testing.T) {
	s := Site{Hosts: []string{" App.Example.COM. ", "*.Lan.Example.com"}, Upstream: " HTTP://Nas.local ",
		RequestHeaders: map[string]string{"x-foo": "bar"}}
	if err := s.normalize(false); err != nil {
		t.Fatal(err)
	}
	if s.Hosts[0] != "app.example.com" || s.Hosts[1] != "*.lan.example.com" {
		t.Fatalf("hosts %v", s.Hosts)
	}
	if s.PathPrefix != "/" || s.Upstream != "http://nas.local:80" || s.Name != "app.example.com" {
		t.Fatalf("%+v", s)
	}
	if s.RequestHeaders["X-Foo"] != "bar" {
		t.Fatalf("headers %v", s.RequestHeaders)
	}
}

func TestSiteValidation(t *testing.T) {
	base := func() Site { return Site{Hosts: []string{"a.example.com"}, Upstream: "http://127.0.0.1:8080"} }
	cases := map[string]func(*Site){
		"无域名":   func(s *Site) { s.Hosts = nil },
		"IP 域名": func(s *Site) { s.Hosts = []string{"1.2.3.4"} },
		"重复域名":  func(s *Site) { s.Hosts = []string{"a.example.com", "A.example.com"} },
		"过多域名": func(s *Site) {
			s.Hosts = nil
			for i := range 17 {
				s.Hosts = append(s.Hosts, "h"+string(rune('a'+i))+".example.com")
			}
		},
		"通配无后缀":   func(s *Site) { s.Hosts = []string{"*.com"} },
		"上游协议":    func(s *Site) { s.Upstream = "ftp://x:1" },
		"上游账号":    func(s *Site) { s.Upstream = "http://u:p@x:1" },
		"上游查询":    func(s *Site) { s.Upstream = "http://x:1/?a=1" },
		"上游片段":    func(s *Site) { s.Upstream = "http://x:1/#a" },
		"上游端口":    func(s *Site) { s.Upstream = "http://x:70000" },
		"前缀无斜杠":   func(s *Site) { s.PathPrefix = "app" },
		"前缀含点段":   func(s *Site) { s.PathPrefix = "/a/../b" },
		"禁用请求头":   func(s *Site) { s.RequestHeaders = map[string]string{"Host": "x"} },
		"头值换行":    func(s *Site) { s.ResponseHeaders = map[string]string{"X-A": "a\r\nb"} },
		"头名非法":    func(s *Site) { s.ResponseHeaders = map[string]string{"X A": "a"} },
		"CIDR 非法": func(s *Site) { s.Access.AllowCIDRs = []string{"nope"} },
		"证书缺私钥":   func(s *Site) { s.TLS.CertFile = "a.crt" },
		"认证用户名冒号": func(s *Site) { pw := "x"; s.Access.BasicAuth = &BasicAuth{Username: "a:b", Password: &pw} },
		"认证无密码":   func(s *Site) { s.Access.BasicAuth = &BasicAuth{Username: "a"} },
		"认证空密码":   func(s *Site) { pw := ""; s.Access.BasicAuth = &BasicAuth{Username: "a", Password: &pw} },
		"名称过长":    func(s *Site) { s.Name = strings.Repeat("长", 65) },
	}
	for name, mutate := range cases {
		s := base()
		mutate(&s)
		if err := s.normalize(false); err == nil {
			t.Errorf("%s: 应当校验失败", name)
		}
	}
	s := base()
	s.PathPrefix = "/app/"
	s.Access.AllowCIDRs = []string{"192.168.1.5", "10.0.0.7/8", "::ffff:10.1.1.1"}
	if err := s.normalize(false); err != nil {
		t.Fatal(err)
	}
	if s.PathPrefix != "/app" || strings.Join(s.Access.AllowCIDRs, ",") != "192.168.1.5/32,10.0.0.0/8,10.1.1.1/32" {
		t.Fatalf("%+v", s)
	}
}

func TestSettingsNormalize(t *testing.T) {
	s := Settings{HTTPListen: " :80 ", HTTPSListen: "[::1]:443"}
	if err := s.normalize(false); err != nil || s.HTTPListen != ":80" {
		t.Fatalf("%v %+v", err, s)
	}
	for _, bad := range []Settings{
		{HTTPListen: "80"},
		{HTTPListen: "host.name:80"},
		{HTTPListen: ":99999"},
		{HTTPListen: ":80", HTTPSListen: ":80"},
		{DefaultCertFile: "a.crt"},
	} {
		if err := bad.normalize(false); err == nil {
			t.Errorf("%+v 应当失败", bad)
		}
	}
}

func TestSecretsAreNeverExposed(t *testing.T) {
	e := newEnv(t, nil)
	pw := "s3cret-密码"
	v := e.addSite("http://127.0.0.1:9", func(s *Site) {
		s.Access.BasicAuth = &BasicAuth{Username: "admin", Password: &pw}
	})
	out, _ := json.Marshal(v)
	if strings.Contains(string(out), "s3cret") || strings.Contains(string(out), "pbkdf2") || strings.Contains(string(out), `"password"`) {
		t.Fatalf("公开视图泄露了密码: %s", out)
	}
	if ba := v.Site.Access.BasicAuth; ba == nil || !ba.PasswordSet || ba.Username != "admin" {
		t.Fatalf("%+v", ba)
	}
	raw, _ := os.ReadFile(e.path)
	if strings.Contains(string(raw), "s3cret") {
		t.Fatal("明文密码被写入磁盘")
	}
	if !strings.Contains(string(raw), "pbkdf2-sha256$") {
		t.Fatal("磁盘上应保存 PBKDF2 哈希")
	}
	if runtime.GOOS != "windows" {
		if info, _ := os.Stat(e.path); info.Mode().Perm() != 0600 {
			t.Fatalf("权限 %v", info.Mode())
		}
	}
}

func TestUpdatePreservesPasswordAndRejectsClientHash(t *testing.T) {
	e := newEnv(t, nil)
	pw := "secret"
	v := e.addSite("http://127.0.0.1:9", func(s *Site) { s.Access.BasicAuth = &BasicAuth{Username: "u", Password: &pw} })
	id := v.Site.ID
	e.m.mu.RLock()
	oldHash := e.m.sites[0].Access.BasicAuth.PasswordHash
	e.m.mu.RUnlock()

	// 不提交密码 -> 保留旧哈希；提交的 password_hash 被忽略。
	_, err := e.m.Update(id, Site{Name: "x", Enabled: true, Hosts: []string{"app.example.com"}, Upstream: "http://127.0.0.1:9",
		Access: Access{BasicAuth: &BasicAuth{Username: "u2", PasswordHash: "pbkdf2-sha256$1000$AAAAAAAAAAA$AAAA"}}})
	if err != nil {
		t.Fatal(err)
	}
	e.m.mu.RLock()
	got := e.m.sites[0].Access.BasicAuth
	e.m.mu.RUnlock()
	if got.PasswordHash != oldHash || got.Username != "u2" {
		t.Fatalf("应保留旧哈希: %+v", got)
	}
	// 新建时不能直接给哈希。
	_, err = e.m.Create(Site{Hosts: []string{"b.example.com"}, Upstream: "http://127.0.0.1:9",
		Access: Access{BasicAuth: &BasicAuth{Username: "u", PasswordHash: oldHash}}})
	if err == nil {
		t.Fatal("创建时提交哈希应被拒绝")
	}
	// 提交新密码 -> 哈希改变。
	np := "another"
	if _, err := e.m.Update(id, Site{Hosts: []string{"app.example.com"}, Upstream: "http://127.0.0.1:9",
		Access: Access{BasicAuth: &BasicAuth{Username: "u2", Password: &np}}}); err != nil {
		t.Fatal(err)
	}
	e.m.mu.RLock()
	newHash := e.m.sites[0].Access.BasicAuth.PasswordHash
	e.m.mu.RUnlock()
	if newHash == oldHash {
		t.Fatal("哈希应更新")
	}
	// 去掉 basic_auth -> 关闭认证。
	if _, err := e.m.Update(id, Site{Hosts: []string{"app.example.com"}, Upstream: "http://127.0.0.1:9"}); err != nil {
		t.Fatal(err)
	}
	if e.m.List()[0].Site.Access.BasicAuth != nil {
		t.Fatal("basic_auth 应被清除")
	}
}

func TestPersistenceReload(t *testing.T) {
	e := newEnv(t, nil)
	pw := "pw"
	e.addSite("http://127.0.0.1:9", func(s *Site) {
		s.PathPrefix = "/x"
		s.RequestHeaders = map[string]string{"X-A": "1"}
		s.Access.BasicAuth = &BasicAuth{Username: "u", Password: &pw}
	})
	if _, err := e.m.SetSettings(Settings{HTTPListen: "127.0.0.1:0", RedirectHTTPToHTTPS: true}); err != nil {
		t.Fatal(err)
	}
	e.m.Close()

	m2, err := Open(t.Context(), e.opts)
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()
	if s := m2.Settings(); s.HTTPListen != "127.0.0.1:0" || !s.RedirectHTTPToHTTPS {
		t.Fatalf("%+v", s)
	}
	list := m2.List()
	if len(list) != 1 || list[0].Site.PathPrefix != "/x" || list[0].Site.RequestHeaders["X-A"] != "1" ||
		!list[0].Site.Access.BasicAuth.PasswordSet {
		t.Fatalf("%+v", list)
	}
	// 重载后哈希仍可用于认证。
	if m2.router.Load().match("app.example.com", "/x/y").auth.check("u", "pw", nil) != authOK {
		t.Fatal("重载后认证失败")
	}
}

func TestReadConfigRejectsBadFiles(t *testing.T) {
	dir := t.TempDir()
	write := func(content string) string {
		p := dir + "/c.json"
		_ = os.WriteFile(p, []byte(content), 0600)
		return p
	}
	for name, content := range map[string]string{
		"未知字段": `{"version":1,"settings":{},"sites":[],"x":1}`,
		"版本":   `{"version":2,"settings":{},"sites":[]}`,
		"坏 ID": `{"version":1,"settings":{},"sites":[{"id":"zz","hosts":["a.example.com"],"upstream":"http://a:1"}]}`,
		"额外数据": `{"version":1,"settings":{},"sites":[]} {}`,
	} {
		if _, _, err := readConfig(write(content)); err == nil {
			t.Errorf("%s: 应当失败", name)
		}
	}
	if _, _, err := readConfig(dir + "/missing.json"); err != nil {
		t.Fatalf("缺失文件应视为空配置: %v", err)
	}
}

func TestSiteLimitAndNotFound(t *testing.T) {
	e := newEnv(t, nil)
	for i := range maxSites {
		if _, err := e.m.Create(Site{Hosts: []string{"h" + string(rune('a'+i%26)) + string(rune('a'+i/26)) + ".example.com"}, Upstream: "http://127.0.0.1:9"}); err != nil {
			t.Fatal(i, err)
		}
	}
	if _, err := e.m.Create(Site{Hosts: []string{"over.example.com"}, Upstream: "http://127.0.0.1:9"}); err == nil {
		t.Fatal("应限制站点数量")
	}
	if _, err := e.m.Update("000000000000000000000000", Site{Hosts: []string{"a.example.com"}, Upstream: "http://a:1"}); err != ErrNotFound {
		t.Fatal(err)
	}
	if err := e.m.Delete("000000000000000000000000"); err != ErrNotFound {
		t.Fatal(err)
	}
	if _, err := e.m.SetEnabled("000000000000000000000000", true); err != ErrNotFound {
		t.Fatal(err)
	}
}

func TestPublicJSONShape(t *testing.T) {
	e := newEnv(t, nil)
	v := e.addSite("http://127.0.0.1:9", nil)
	out, _ := json.Marshal(v)
	for _, key := range []string{`"hosts"`, `"path_prefix":"/"`, `"upstream_insecure_skip_verify"`, `"request_headers":{}`,
		`"allow_cidrs":[]`, `"basic_auth":null`, `"requests":0`} {
		if !strings.Contains(string(out), key) {
			t.Errorf("缺少 %s: %s", key, out)
		}
	}
}

func TestLegacyEnabledFieldInConfigIsIgnored(t *testing.T) {
	path := t.TempDir() + "/old.json"
	old := `{"version":1,"settings":{"enabled":true,"http_listen":":8080","https_listen":"","listen_ipv6":false,` +
		`"redirect_http_to_https":false,"default_cert_file":"","default_key_file":""},"sites":[]}`
	if err := os.WriteFile(path, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	settings, _, err := readConfig(path)
	if err != nil || settings.HTTPListen != ":8080" {
		t.Fatalf("%v %+v", err, settings)
	}
	// 重新保存后不再写出 enabled。
	if err := writeConfig(path, settings, nil); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), `"enabled"`) {
		t.Fatalf("不应再写出 enabled: %s", raw)
	}
	m, err := Open(t.Context(), Options{Path: path, Listen: func(string, string) (net.Listener, error) { return net.Listen("tcp4", "127.0.0.1:0") }})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if len(m.Status().Listeners) != 1 {
		t.Fatal("Manager 存在即启用，只要配置了监听就应启动")
	}
}
