package proxy

import (
	"crypto/tls"
	"net/http"
	"testing"
)

func TestACMEChallengeOnHTTPOnly(t *testing.T) {
	be := echoBackend(t)
	dir := t.TempDir()
	cert, key := genCert(t, dir, "d", "default.test", "default.test")
	var gotHost string
	e := newEnv(t, func(o *Options) {
		o.ACMEChallenge = func(host, token string) (string, bool) {
			gotHost = host
			if token == "tok" {
				return "tok.keyauth", true
			}
			return "", false
		}
	})
	e.addSite(be.URL, nil)
	if _, err := e.m.SetSettings(Settings{Enabled: true, HTTPListen: "127.0.0.1:0", HTTPSListen: "127.0.0.1:0",
		RedirectHTTPToHTTPS: true, DefaultCertFile: cert, DefaultKeyFile: key}); err != nil {
		t.Fatal(err)
	}
	httpAddr := listenerAddr(t, e.m, "http")
	// 即使开启了 HTTPS 跳转且 Host 是已配置站点，命中的挑战也先于跳转与路由。
	resp, body := get(t, "http://"+httpAddr, "app.example.com:80", "/.well-known/acme-challenge/tok", nil)
	if resp.StatusCode != 200 || body != "tok.keyauth" || resp.Header.Get("Content-Type") != "text/plain" || gotHost != "app.example.com" {
		t.Fatalf("%d %q %v host=%q", resp.StatusCode, body, resp.Header, gotHost)
	}
	// 未命中：继续原流程（跳转）。
	if resp, _ := get(t, "http://"+httpAddr, "app.example.com", "/.well-known/acme-challenge/other", nil); resp.StatusCode != http.StatusPermanentRedirect {
		t.Fatalf("%d", resp.StatusCode)
	}
	// 非 GET 不处理。
	req, _ := http.NewRequest("POST", "http://"+httpAddr+"/.well-known/acme-challenge/tok", nil)
	req.Host = "app.example.com"
	pr, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	pr.Body.Close()
	if pr.StatusCode != http.StatusPermanentRedirect {
		t.Fatalf("%d", pr.StatusCode)
	}
	// HTTPS 监听不处理。
	httpsAddr := listenerAddr(t, e.m, "https")
	tr := &http.Transport{TLSClientConfig: insecureTLS()}
	defer tr.CloseIdleConnections()
	hreq, _ := http.NewRequest("GET", "https://"+httpsAddr+"/.well-known/acme-challenge/tok", nil)
	hreq.Host = "app.example.com"
	hr, err := (&http.Client{Transport: tr}).Do(hreq)
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 64)
	n, _ := hr.Body.Read(b)
	hr.Body.Close()
	if string(b[:n]) == "tok.keyauth" {
		t.Fatal("HTTPS 不应处理 ACME 挑战")
	}
}

func insecureTLS() *tls.Config { return &tls.Config{InsecureSkipVerify: true} }
