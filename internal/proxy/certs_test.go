package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"slices"
	"testing"
	"time"
)

type fakeProvider struct {
	cn    map[string]*tls.Certificate
	calls []string
}

func (f *fakeProvider) GetCertificate(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
	f.calls = append(f.calls, h.ServerName)
	if c, ok := f.cn[h.ServerName]; ok {
		return c, nil
	}
	return nil, errors.New("not managed")
}

func loadPair(t *testing.T, c, k string) *tls.Certificate {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(c, k)
	if err != nil {
		t.Fatal(err)
	}
	return &cert
}

func cnOf(t *testing.T, cert *tls.Certificate) string {
	t.Helper()
	leaf, err := parseLeaf(cert)
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

func TestSNICertSelectionOrder(t *testing.T) {
	dir := t.TempDir()
	siteC, siteK := genCert(t, dir, "site", "site-cert", "app.example.com")
	defC, defK := genCert(t, dir, "def", "default-cert", "x")
	provC, provK := genCert(t, dir, "prov", "provider-cert", "acme.example.com")
	prov := &fakeProvider{cn: map[string]*tls.Certificate{"acme.example.com": loadPair(t, provC, provK)}}

	e := newEnv(t, func(o *Options) { o.Certs = prov })
	e.addSite("http://127.0.0.1:9", func(s *Site) { s.TLS = SiteTLS{CertFile: siteC, KeyFile: siteK} })
	e.addSite("http://127.0.0.1:9", func(s *Site) {
		s.Hosts = []string{"*.wild.example.com", "acme.example.com"} // 无站点证书 -> 证书提供者
	})
	if _, err := e.m.SetSettings(Settings{Enabled: false, DefaultCertFile: defC, DefaultKeyFile: defK}); err != nil {
		t.Fatal(err)
	}
	get := func(sni string) (string, error) {
		cert, err := e.m.certs.GetCertificate(&tls.ClientHelloInfo{ServerName: sni})
		if err != nil {
			return "", err
		}
		return cnOf(t, cert), nil
	}
	for sni, want := range map[string]string{
		"app.example.com":    "site-cert",     // 站点证书
		"APP.example.com.":   "site-cert",     // 大小写与末尾点
		"acme.example.com":   "provider-cert", // 证书提供者
		"unknown.org":        "default-cert",  // 默认证书兜底
		"":                   "default-cert",  // 无 SNI
		"x.wild.example.com": "default-cert",  // 提供者拒绝 -> 默认
	} {
		if got, err := get(sni); err != nil || got != want {
			t.Errorf("SNI %q: got %q err %v, want %q", sni, got, err, want)
		}
	}
	if !slices.Contains(prov.calls, "acme.example.com") || slices.Contains(prov.calls, "app.example.com") {
		t.Fatalf("提供者调用 %v（有站点证书的 SNI 不应询问提供者）", prov.calls)
	}
}

func TestNoCertificateReturnsErrorAndLogs(t *testing.T) {
	e := newEnv(t, nil)
	if _, err := e.m.certs.GetCertificate(&tls.ClientHelloInfo{ServerName: "nothing.example.com"}); err == nil {
		t.Fatal("没有任何证书时应返回错误")
	}
	found := false
	for _, ev := range e.m.Logs() {
		found = found || (ev.Kind == "cert" && ev.Level == "error")
	}
	if !found {
		t.Fatal("应写入证书错误日志")
	}
}

func TestCertHotReloadAndStaleFallback(t *testing.T) {
	dir := t.TempDir()
	c, k := genCert(t, dir, "hot", "v1", "app.example.com")
	e := newEnv(t, nil)
	e.addSite("http://127.0.0.1:9", func(s *Site) { s.TLS = SiteTLS{CertFile: c, KeyFile: k} })
	cn := func() string {
		cert, err := e.m.certs.GetCertificate(&tls.ClientHelloInfo{ServerName: "app.example.com"})
		if err != nil {
			t.Fatal(err)
		}
		return cnOf(t, cert)
	}
	if cn() != "v1" {
		t.Fatal("初始证书")
	}
	// 覆盖证书文件（并保证 mtime 变化）。
	n1, n2 := genCert(t, t.TempDir(), "hot", "v2", "app.example.com")
	copyFile(t, n1, c)
	copyFile(t, n2, k)
	future := time.Now().Add(time.Hour)
	_ = os.Chtimes(c, future, future)
	_ = os.Chtimes(k, future, future)
	if cn() != "v2" {
		t.Fatal("证书文件变更后应热加载")
	}
	// 损坏证书文件：继续使用旧证书并记录警告。
	if err := os.WriteFile(c, []byte("garbage"), 0600); err != nil {
		t.Fatal(err)
	}
	later := future.Add(time.Hour)
	_ = os.Chtimes(c, later, later)
	if cn() != "v2" {
		t.Fatal("新证书损坏时应继续使用旧证书")
	}
	warned := false
	for _, ev := range e.m.Logs() {
		warned = warned || (ev.Kind == "cert" && ev.Level == "warn")
	}
	if !warned {
		t.Fatal("应记录重载失败警告")
	}
	// Reload 清空缓存后，损坏文件无旧证书可用 -> 错误。
	e.m.Reload()
	if _, err := e.m.certs.GetCertificate(&tls.ClientHelloInfo{ServerName: "app.example.com"}); err == nil {
		t.Fatal("缓存清空后损坏的证书应报错")
	}
}

func TestSaveRejectsUnloadableCertFiles(t *testing.T) {
	e := newEnv(t, nil)
	_, err := e.m.Create(Site{Hosts: []string{"a.example.com"}, Upstream: "http://a:1", TLS: SiteTLS{CertFile: "/nope.crt", KeyFile: "/nope.key"}})
	if err == nil {
		t.Fatal("证书无法加载时应拒绝保存")
	}
	if _, err := e.m.SetSettings(Settings{DefaultCertFile: "/nope.crt", DefaultKeyFile: "/nope.key"}); err == nil {
		t.Fatal("默认证书无法加载时应拒绝保存")
	}
}

func TestHTTPSEndToEndWithSNI(t *testing.T) {
	dir := t.TempDir()
	siteC, siteK := genCert(t, dir, "site", "site-cert", "app.example.com")
	defC, defK := genCert(t, dir, "def", "default-cert")
	be := echoBackend(t)
	e := newEnv(t, nil)
	e.addSite(be.URL, func(s *Site) { s.TLS = SiteTLS{CertFile: siteC, KeyFile: siteK} })
	if _, err := e.m.SetSettings(Settings{Enabled: true, HTTPSListen: "127.0.0.1:0", DefaultCertFile: defC, DefaultKeyFile: defK}); err != nil {
		t.Fatal(err)
	}
	addr := listenerAddr(t, e.m, "https")
	if cn, err := peerCN(t, addr, "app.example.com"); err != nil || cn != "site-cert" {
		t.Fatalf("%q %v", cn, err)
	}
	if cn, err := peerCN(t, addr, "other.example.com"); err != nil || cn != "default-cert" {
		t.Fatalf("%q %v", cn, err)
	}
	// 去掉默认证书后，未知 SNI 握手失败。
	if _, err := e.m.SetSettings(Settings{Enabled: true, HTTPSListen: "127.0.0.1:0"}); err != nil {
		t.Fatal(err)
	}
	if _, err := peerCN(t, listenerAddr(t, e.m, "https"), "other.example.com"); err == nil {
		t.Fatal("无可用证书时握手应失败")
	}
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, b, 0600); err != nil {
		t.Fatal(err)
	}
}

func parseLeaf(cert *tls.Certificate) (string, error) {
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return "", err
	}
	return leaf.Subject.CommonName, nil
}
