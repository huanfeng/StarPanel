package proxy

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func echoBackend(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "yes")
		fmt.Fprintf(w, "path=%s query=%s host=%s xff=%s xfh=%s xfp=%s auth=%q xa=%q hop=%t",
			r.URL.Path, r.URL.RawQuery, r.Host, r.Header.Get("X-Forwarded-For"), r.Header.Get("X-Forwarded-Host"),
			r.Header.Get("X-Forwarded-Proto"), r.Header.Get("Authorization"), r.Header.Get("X-A"), r.Header.Get(hopHeader) != "")
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestProxyBasicsAndForwardedHeaders(t *testing.T) {
	be := echoBackend(t)
	e := newEnv(t, nil)
	e.addSite(be.URL, nil)
	front := e.front()
	resp, body := get(t, front.URL, "app.example.com", "/a/b?x=1", func(r *http.Request) {
		r.Header.Set("X-Forwarded-For", "6.6.6.6") // 伪造值必须被丢弃
	})
	if resp.StatusCode != 200 || resp.Header.Get("X-Backend") != "yes" {
		t.Fatalf("%d %v", resp.StatusCode, resp.Header)
	}
	for _, want := range []string{"path=/a/b", "query=x=1", "xff=127.0.0.1", "xfh=app.example.com", "xfp=http", "hop=true"} {
		if !strings.Contains(body, want) {
			t.Errorf("缺少 %q: %s", want, body)
		}
	}
	if strings.Contains(body, "6.6.6.6") {
		t.Fatal("不应信任客户端伪造的 X-Forwarded-For")
	}
	// 默认 Host 指向上游。
	if !strings.Contains(body, "host="+strings.TrimPrefix(be.URL, "http://")) {
		t.Fatalf("上游应看到自身 Host: %s", body)
	}
	st := e.m.List()[0].Status
	if st.Requests != 1 || st.LastAccessAt.IsZero() {
		t.Fatalf("%+v", st)
	}
}

func TestPreserveHostStripPrefixAndHeaderRewrite(t *testing.T) {
	be := echoBackend(t)
	e := newEnv(t, nil)
	e.addSite(be.URL+"/base", func(s *Site) {
		s.PathPrefix = "/app"
		s.StripPrefix = true
		s.PreserveHost = true
		s.RequestHeaders = map[string]string{"x-a": "added"}
		s.ResponseHeaders = map[string]string{"X-Backend": "overridden", "X-Extra": "1"}
	})
	front := e.front()
	resp, body := get(t, front.URL, "app.example.com:8080", "/app/page", func(r *http.Request) {
		r.Header.Set("X-A", "client")
	})
	for _, want := range []string{"path=/base/page", "host=app.example.com:8080", `xa="added"`} {
		if !strings.Contains(body, want) {
			t.Errorf("缺少 %q: %s", want, body)
		}
	}
	if resp.Header.Get("X-Backend") != "overridden" || resp.Header.Get("X-Extra") != "1" {
		t.Fatalf("响应头未改写: %v", resp.Header)
	}
	if _, body := get(t, front.URL, "app.example.com", "/app", nil); !strings.Contains(body, "path=/base/") {
		t.Fatalf("前缀本身应映射到根: %s", body)
	}
	if resp, _ := get(t, front.URL, "app.example.com", "/other", nil); resp.StatusCode != 404 {
		t.Fatalf("前缀之外应 404: %d", resp.StatusCode)
	}
}

func TestNotFoundAndDotSegments(t *testing.T) {
	be := echoBackend(t)
	e := newEnv(t, nil)
	e.addSite(be.URL, nil)
	front := e.front()
	resp, body := get(t, front.URL, "nope.example.com", "/", nil)
	if resp.StatusCode != 404 || !strings.Contains(body, "404") {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	// 用原始连接发送带 .. 的路径。
	conn, err := net.Dial("tcp", strings.TrimPrefix(front.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprint(conn, "GET /a/../b HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n")
	line, _ := bufio.NewReader(conn).ReadString('\n')
	if !strings.Contains(line, "400") {
		t.Fatalf("路径含 .. 应 400: %s", line)
	}
}

func TestAccessControl(t *testing.T) {
	be := echoBackend(t)
	cases := []struct {
		name        string
		allow, deny []string
		want        int
	}{
		{"无限制", nil, nil, 200},
		{"允许列表命中", []string{"127.0.0.0/8"}, nil, 200},
		{"允许列表未命中", []string{"10.0.0.0/8"}, nil, 403},
		{"拒绝命中", nil, []string{"127.0.0.1"}, 403},
		{"deny 优先于 allow", []string{"127.0.0.0/8"}, []string{"127.0.0.1/32"}, 403},
		{"仅 deny 未命中", nil, []string{"10.0.0.0/8"}, 200},
		{"IPv6 映射", []string{"::ffff:127.0.0.1"}, nil, 200},
	}
	for _, c := range cases {
		e := newEnv(t, nil)
		e.addSite(be.URL, func(s *Site) { s.Access.AllowCIDRs, s.Access.DenyCIDRs = c.allow, c.deny })
		front := e.front()
		resp, _ := get(t, front.URL, "app.example.com", "/", func(r *http.Request) {
			r.Header.Set("X-Forwarded-For", "10.1.1.1") // 不应影响判断
		})
		if resp.StatusCode != c.want {
			t.Errorf("%s: %d want %d", c.name, resp.StatusCode, c.want)
		}
	}
}

func TestBasicAuth(t *testing.T) {
	be := echoBackend(t)
	e := newEnv(t, nil)
	pw := "hunter2"
	e.addSite(be.URL, func(s *Site) { s.Access.BasicAuth = &BasicAuth{Username: "alice", Password: &pw} })
	front := e.front()
	resp, _ := get(t, front.URL, "app.example.com", "/", nil)
	if resp.StatusCode != 401 || !strings.HasPrefix(resp.Header.Get("WWW-Authenticate"), "Basic ") {
		t.Fatalf("%d %v", resp.StatusCode, resp.Header)
	}
	for _, creds := range [][2]string{{"alice", "wrong"}, {"bob", "hunter2"}, {"", ""}} {
		resp, _ := get(t, front.URL, "app.example.com", "/", func(r *http.Request) { r.SetBasicAuth(creds[0], creds[1]) })
		if resp.StatusCode != 401 {
			t.Errorf("%v: %d", creds, resp.StatusCode)
		}
	}
	resp, body := get(t, front.URL, "app.example.com", "/", func(r *http.Request) { r.SetBasicAuth("alice", "hunter2") })
	if resp.StatusCode != 200 {
		t.Fatalf("%d", resp.StatusCode)
	}
	if !strings.Contains(body, `auth=""`) {
		t.Fatalf("Authorization 不应转发给上游: %s", body)
	}
}

func TestBasicAuthNotAppliedBeforeAccessControl(t *testing.T) {
	be := echoBackend(t)
	e := newEnv(t, nil)
	pw := "x"
	e.addSite(be.URL, func(s *Site) {
		s.Access.DenyCIDRs = []string{"127.0.0.1"}
		s.Access.BasicAuth = &BasicAuth{Username: "a", Password: &pw}
	})
	resp, _ := get(t, e.front().URL, "app.example.com", "/", nil)
	if resp.StatusCode != 403 {
		t.Fatalf("访问控制应先于 Basic 认证: %d", resp.StatusCode)
	}
}

func TestUpstreamErrorReturns502WithoutLeaking(t *testing.T) {
	port := freePort(t) // 无人监听
	e := newEnv(t, nil)
	e.addSite("http://127.0.0.1:"+port, nil)
	front := e.front()
	for range 3 {
		resp, body := get(t, front.URL, "app.example.com", "/", nil)
		if resp.StatusCode != 502 || strings.Contains(body, port) || strings.Contains(body, "127.0.0.1") {
			t.Fatalf("%d %q", resp.StatusCode, body)
		}
	}
	st := e.m.List()[0].Status
	if st.Errors != 3 || st.LastError == "" || st.LastErrorAt.IsZero() {
		t.Fatalf("%+v", st)
	}
	n := 0
	for _, ev := range e.m.Logs() {
		if ev.Kind == "upstream" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("上游错误日志应被限频为 1 条，实际 %d", n)
	}
}

func TestWebSocketUpgradePassthrough(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil || !strings.EqualFold(req.Header.Get("Upgrade"), "testproto") {
					return
				}
				fmt.Fprint(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: testproto\r\nX-Up: 1\r\n\r\n")
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					fmt.Fprint(c, "echo:"+line)
				}
			}()
		}
	}()
	e := newEnv(t, nil)
	e.addSite("http://"+ln.Addr().String(), func(s *Site) { s.ResponseHeaders = map[string]string{"X-Added": "ws"} })
	front := e.front()

	conn, err := net.Dial("tcp", strings.TrimPrefix(front.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprint(conn, "GET /socket HTTP/1.1\r\nHost: app.example.com\r\nConnection: Upgrade\r\nUpgrade: testproto\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 101 || resp.Header.Get("X-Up") != "1" || resp.Header.Get("X-Added") != "ws" {
		t.Fatalf("%d %v", resp.StatusCode, resp.Header)
	}
	fmt.Fprint(conn, "hello\n")
	line, err := br.ReadString('\n')
	if err != nil || line != "echo:hello\n" {
		t.Fatalf("%q %v", line, err)
	}
}

func TestStreamingResponseIsFlushed(t *testing.T) {
	release := make(chan struct{})
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: one\n\n")
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
		fmt.Fprint(w, "data: two\n\n")
	}))
	defer be.Close()
	e := newEnv(t, nil)
	e.addSite(be.URL, nil)
	front := e.front()
	req, _ := http.NewRequest("GET", front.URL, nil)
	req.Host = "app.example.com"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	got := make(chan string, 1)
	go func() { l, _ := br.ReadString('\n'); got <- l }()
	select {
	case l := <-got:
		if l != "data: one\n" {
			t.Fatal(l)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("第一块数据应在上游结束前到达（FlushInterval -1）")
	}
	close(release)
	rest, _ := io.ReadAll(br)
	if !strings.Contains(string(rest), "data: two") {
		t.Fatalf("%q", rest)
	}
}

func TestLoopHeaderIsRejected(t *testing.T) {
	be := echoBackend(t)
	e := newEnv(t, nil)
	e.addSite(be.URL, nil)
	resp, _ := get(t, e.front().URL, "app.example.com", "/", func(r *http.Request) { r.Header.Set(hopHeader, e.m.hop) })
	if resp.StatusCode != http.StatusLoopDetected {
		t.Fatalf("%d", resp.StatusCode)
	}
}

func TestDisabledSiteAndDeleteStopServing(t *testing.T) {
	be := echoBackend(t)
	e := newEnv(t, nil)
	v := e.addSite(be.URL, nil)
	front := e.front()
	if resp, _ := get(t, front.URL, "app.example.com", "/", nil); resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode)
	}
	if _, err := e.m.SetEnabled(v.Site.ID, false); err != nil {
		t.Fatal(err)
	}
	if resp, _ := get(t, front.URL, "app.example.com", "/", nil); resp.StatusCode != 404 {
		t.Fatalf("停用后应 404: %d", resp.StatusCode)
	}
	if _, err := e.m.SetEnabled(v.Site.ID, true); err != nil {
		t.Fatal(err)
	}
	if resp, _ := get(t, front.URL, "app.example.com", "/", nil); resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode)
	}
	if err := e.m.Delete(v.Site.ID); err != nil {
		t.Fatal(err)
	}
	if resp, _ := get(t, front.URL, "app.example.com", "/", nil); resp.StatusCode != 404 || len(e.m.List()) != 0 {
		t.Fatal("删除后应 404")
	}
}

func TestUpstreamInsecureSkipVerify(t *testing.T) {
	be := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "secure") }))
	defer be.Close()
	e := newEnv(t, nil)
	v := e.addSite(be.URL, nil)
	front := e.front()
	if resp, _ := get(t, front.URL, "app.example.com", "/", nil); resp.StatusCode != 502 {
		t.Fatalf("自签上游默认应校验失败: %d", resp.StatusCode)
	}
	if _, err := e.m.Update(v.Site.ID, Site{Enabled: true, Hosts: []string{"app.example.com"}, Upstream: be.URL, UpstreamInsecureSkipTLS: true}); err != nil {
		t.Fatal(err)
	}
	if resp, body := get(t, front.URL, "app.example.com", "/", nil); resp.StatusCode != 200 || body != "secure" {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
}
