package proxy

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestSettingsEndpoints(t *testing.T) {
	eps := func(s Settings) string {
		var parts []string
		for _, e := range s.endpoints() {
			parts = append(parts, e.key())
		}
		return strings.Join(parts, " ")
	}
	cases := []struct {
		s    Settings
		want string
	}{
		{Settings{HTTPListen: ":80"}, "http|tcp4|0.0.0.0:80"},
		{Settings{HTTPListen: ":80", ListenIPv6: true}, "http|tcp4|0.0.0.0:80 http|tcp6|[::]:80"},
		{Settings{HTTPSListen: "192.168.1.2:443"}, "https|tcp4|192.168.1.2:443"},
		{Settings{HTTPSListen: "192.168.1.2:443", ListenIPv6: true}, "https|tcp4|192.168.1.2:443 https|tcp6|[::]:443"},
		{Settings{HTTPListen: "[::1]:8080", ListenIPv6: true}, "http|tcp6|[::1]:8080"},
		{Settings{HTTPListen: ":80", HTTPSListen: ":443", ListenIPv6: true},
			"http|tcp4|0.0.0.0:80 http|tcp6|[::]:80 https|tcp4|0.0.0.0:443 https|tcp6|[::]:443"},
		{Settings{}, ""},
	}
	for _, c := range cases {
		if got := eps(c.s); got != c.want {
			t.Errorf("%+v:\n got %s\nwant %s", c.s, got, c.want)
		}
	}
}

func TestIPv6ListenIsOptionalAndUsesInjectedListen(t *testing.T) {
	var calls []string
	e := newEnv(t, func(o *Options) {
		o.Listen = func(network, addr string) (net.Listener, error) {
			calls = append(calls, network+" "+addr)
			return net.Listen("tcp4", "127.0.0.1:0")
		}
	})
	if _, err := e.m.SetSettings(Settings{Enabled: true, HTTPListen: ":8080"}); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 || calls[0] != "tcp4 0.0.0.0:8080" {
		t.Fatalf("默认只监听 IPv4: %v", calls)
	}
	if _, err := e.m.SetSettings(Settings{Enabled: true, HTTPListen: ":8080", ListenIPv6: true}); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 2 || calls[1] != "tcp6 [::]:8080" {
		t.Fatalf("开启后应只新增 IPv6 监听而保留 IPv4: %v", calls)
	}
	if n := len(e.m.Status().Listeners); n != 2 {
		t.Fatalf("%d", n)
	}
}

func TestListenersStartStopAndServe(t *testing.T) {
	be := echoBackend(t)
	e := newEnv(t, nil)
	e.addSite(be.URL, nil)
	st, err := e.m.SetSettings(Settings{Enabled: true, HTTPListen: "127.0.0.1:0"})
	if err != nil || len(st.Listeners) != 1 || st.Listeners[0].State != "listening" {
		t.Fatalf("%v %+v", err, st)
	}
	addr := listenerAddr(t, e.m, "http")
	if _, body := get(t, "http://"+addr, "app.example.com", "/x", nil); !strings.Contains(body, "path=/x") {
		t.Fatal(body)
	}
	// 相同设置再次应用：监听保持不变（同一个端口）。
	if _, err := e.m.SetSettings(Settings{Enabled: true, HTTPListen: "127.0.0.1:0", RedirectHTTPToHTTPS: true}); err != nil {
		t.Fatal(err)
	}
	if listenerAddr(t, e.m, "http") != addr {
		t.Fatal("未变化的监听不应重启")
	}
	// 关闭。
	st, _ = e.m.SetSettings(Settings{Enabled: false, HTTPListen: "127.0.0.1:0"})
	if len(st.Listeners) != 0 {
		t.Fatalf("%+v", st)
	}
	if c, err := net.DialTimeout("tcp", addr, 500*time.Millisecond); err == nil {
		c.Close()
		t.Fatal("停用后端口应已关闭")
	}
}

func TestPortConflictReportedWithoutAffectingOthers(t *testing.T) {
	busy, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	e := newEnv(t, nil)
	st, err := e.m.SetSettings(Settings{Enabled: true, HTTPListen: busy.Addr().String(), HTTPSListen: "127.0.0.1:0"})
	if err != nil {
		t.Fatalf("端口占用不应使设置保存失败: %v", err)
	}
	var httpSt, httpsSt ListenerStatus
	for _, l := range st.Listeners {
		if l.Name == "http" {
			httpSt = l
		} else {
			httpsSt = l
		}
	}
	if httpSt.State != "error" || httpSt.Error == "" || httpsSt.State != "listening" {
		t.Fatalf("%+v", st)
	}
	if e.m.Settings().HTTPListen != busy.Addr().String() {
		t.Fatal("设置应已保存")
	}
	logged := false
	for _, ev := range e.m.Logs() {
		logged = logged || (ev.Kind == "listener" && ev.Level == "error")
	}
	if !logged {
		t.Fatal("应记录监听失败日志")
	}
	// 释放端口后 Reload 重试成功，且 HTTPS 监听保持不变。
	httpsAddr := httpsSt.Addr
	busy.Close()
	e.m.Reload()
	if listenerAddr(t, e.m, "http") == "" || listenerAddr(t, e.m, "https") != httpsAddr {
		t.Fatalf("%+v", e.m.Status())
	}
}

func TestHTTPToHTTPSRedirect(t *testing.T) {
	be := echoBackend(t)
	dir := t.TempDir()
	cert, key := genCert(t, dir, "d", "default.test", "default.test")
	e := newEnv(t, nil)
	e.addSite(be.URL, nil)
	if _, err := e.m.SetSettings(Settings{Enabled: true, HTTPListen: "127.0.0.1:0", HTTPSListen: "127.0.0.1:0",
		RedirectHTTPToHTTPS: true, DefaultCertFile: cert, DefaultKeyFile: key}); err != nil {
		t.Fatal(err)
	}
	httpAddr, httpsAddr := listenerAddr(t, e.m, "http"), listenerAddr(t, e.m, "https")
	_, httpsPort, _ := net.SplitHostPort(httpsAddr)
	resp, _ := get(t, "http://"+httpAddr, "app.example.com", "/p/q?a=b", nil)
	if resp.StatusCode != http.StatusPermanentRedirect || resp.Header.Get("Location") != "https://app.example.com:"+httpsPort+"/p/q?a=b" {
		t.Fatalf("%d %v", resp.StatusCode, resp.Header)
	}
	// 未配置的 Host 不跳转，直接 404。
	if resp, _ := get(t, "http://"+httpAddr, "stranger.example.com", "/", nil); resp.StatusCode != 404 {
		t.Fatalf("%d", resp.StatusCode)
	}
	// 关闭跳转后 HTTP 直接代理。
	s := e.m.Settings()
	s.RedirectHTTPToHTTPS = false
	if _, err := e.m.SetSettings(s); err != nil {
		t.Fatal(err)
	}
	if resp, _ := get(t, "http://"+httpAddr, "app.example.com", "/", nil); resp.StatusCode != 200 {
		t.Fatalf("%d", resp.StatusCode)
	}
}

func TestRedirectSkippedWhenHTTPSNotListening(t *testing.T) {
	be := echoBackend(t)
	busy, _ := net.Listen("tcp4", "127.0.0.1:0")
	defer busy.Close()
	e := newEnv(t, nil)
	e.addSite(be.URL, nil)
	if _, err := e.m.SetSettings(Settings{Enabled: true, HTTPListen: "127.0.0.1:0", HTTPSListen: busy.Addr().String(), RedirectHTTPToHTTPS: true}); err != nil {
		t.Fatal(err)
	}
	if resp, _ := get(t, "http://"+listenerAddr(t, e.m, "http"), "app.example.com", "/", nil); resp.StatusCode != 200 {
		t.Fatalf("HTTPS 不可用时不应跳转到不可达地址: %d", resp.StatusCode)
	}
}

func TestSelfLoopPrevention(t *testing.T) {
	e := newEnv(t, func(o *Options) {
		o.LocalAddrs = func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("192.168.1.10")} }
		o.Resolve = func(host string) []netip.Addr {
			if host == "me.lan" {
				return []netip.Addr{netip.MustParseAddr("192.168.1.10")}
			}
			return []netip.Addr{netip.MustParseAddr("192.168.1.99")}
		}
	})
	if _, err := e.m.SetSettings(Settings{Enabled: true, HTTPListen: ":18080", HTTPSListen: "192.168.1.10:18443"}); err != nil {
		t.Fatal(err)
	}
	// 注意：真实监听可能因端口占用失败，这与防自环校验无关。
	mk := func(up string) Site {
		return Site{Enabled: true, Hosts: []string{"loop.example.com"}, Upstream: up}
	}
	for _, up := range []string{
		"http://127.0.0.1:18080", "http://localhost:18080", "http://192.168.1.10:18080",
		"http://me.lan:18080", "https://[::1]:18080", "http://192.168.1.10:18443", "http://0.0.0.0:18080",
	} {
		if _, err := e.m.Create(mk(up)); err == nil {
			t.Errorf("%s 应被识别为自环", up)
		}
	}
	for _, up := range []string{
		"http://127.0.0.1:18081", "http://other.lan:18080", "http://192.168.1.99:18080",
		"http://127.0.0.1:18443", // HTTPS 绑定在具体网卡地址，回环地址不是自己
	} {
		v, err := e.m.Create(mk(up))
		if err != nil {
			t.Errorf("%s 不应被拒绝: %v", up, err)
			continue
		}
		_ = e.m.Delete(v.Site.ID)
	}
	// 停用的站点不检查。
	if _, err := e.m.Create(Site{Enabled: false, Hosts: []string{"off.example.com"}, Upstream: "http://127.0.0.1:18080"}); err != nil {
		t.Fatal(err)
	}
}

func TestSettingsChangeRejectedWhenExistingSiteWouldLoop(t *testing.T) {
	e := newEnv(t, nil)
	e.addSite("http://127.0.0.1:18090", nil)
	if _, err := e.m.SetSettings(Settings{Enabled: true, HTTPListen: ":18090"}); err == nil {
		t.Fatal("监听端口与现有站点上游相同应被拒绝")
	}
	if e.m.Settings().HTTPListen != "" || len(e.m.Status().Listeners) != 0 {
		t.Fatal("被拒绝的设置不应生效")
	}
}

func TestLifecycleLogsAndClose(t *testing.T) {
	e := newEnv(t, nil)
	v := e.addSite("http://127.0.0.1:9", nil)
	_, _ = e.m.SetEnabled(v.Site.ID, false)
	_ = e.m.Delete(v.Site.ID)
	var msgs []string
	for _, ev := range e.m.Logs() {
		msgs = append(msgs, ev.Message)
	}
	joined := strings.Join(msgs, "|")
	for _, want := range []string{"已创建", "已停用", "已删除"} {
		if !strings.Contains(joined, want) {
			t.Errorf("缺少日志 %q: %s", want, joined)
		}
	}
	if _, err := e.m.SetSettings(Settings{Enabled: true, HTTPListen: "127.0.0.1:0"}); err != nil {
		t.Fatal(err)
	}
	addr := listenerAddr(t, e.m, "http")
	e.m.Close()
	if c, err := net.DialTimeout("tcp", addr, 500*time.Millisecond); err == nil {
		c.Close()
		t.Fatal("Close 后端口应释放")
	}
	if _, err := e.m.Create(Site{Hosts: []string{"a.example.com"}, Upstream: "http://a:1"}); err == nil {
		t.Fatal("Close 后不应再接受修改")
	}
}
