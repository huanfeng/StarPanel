package outbound

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func ptr(s string) *string { return &s }

// httpProxy 是只处理明文 HTTP 的测试代理，要求账号密码。
func httpProxy(t *testing.T) string {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req := &http.Request{Header: http.Header{"Authorization": r.Header["Proxy-Authorization"]}}
		if user, pass, _ := req.BasicAuth(); user != "u" || pass != "p@ss" {
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		_, _ = io.WriteString(w, "via-proxy "+r.URL.String())
	}))
	t.Cleanup(server.Close)
	return strings.TrimPrefix(server.URL, "http://")
}

func TestProxyIsUsedAndPasswordHidden(t *testing.T) {
	path := filepath.Join(t.TempDir(), "outbound.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s.testURL = "http://download.invalid/file"
	address := httpProxy(t)
	v, err := s.Save(Proxy{Name: " 家用 ", Scheme: "HTTP", Address: address, Username: "u", Password: ptr("p@ss")})
	if err != nil || v.Name != "家用" || !v.PasswordSet {
		t.Fatalf("view = %+v, err = %v", v, err)
	}
	if data, _ := json.Marshal(s.List()); strings.Contains(string(data), "p@ss") {
		t.Fatal("列表不应含密码")
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("文件权限: %v", err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	transport, err := reopened.Transport(v.ID)
	if err != nil {
		t.Fatal(err)
	}
	res, err := (&http.Client{Transport: transport}).Get("http://download.invalid/file")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if string(body) != "via-proxy http://download.invalid/file" {
		t.Fatalf("没有经过代理: %s", body)
	}

	draft := Proxy{ID: v.ID, Name: "改名", Scheme: "http", Address: address, Username: "u"}
	if _, err := s.Test(t.Context(), draft); err != nil {
		t.Fatalf("应沿用已保存的密码: %v", err)
	}
	if _, err := s.Save(draft); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Test(t.Context(), Proxy{ID: v.ID, Name: "x", Scheme: "http", Address: address, Username: "u"}); err != nil {
		t.Fatalf("改名后密码应保留: %v", err)
	}
	draft.Address = "other.example.com:1"
	if _, err := s.Test(t.Context(), draft); err == nil || !strings.Contains(err.Error(), "重新填写密码") {
		t.Fatalf("换地址时不得沿用旧密码: %v", err)
	}
	if _, err := s.Test(t.Context(), Proxy{Name: "x", Scheme: "http", Address: address}); err == nil || !strings.Contains(err.Error(), "407") {
		t.Fatalf("缺少账号应报告 407: %v", err)
	}
}

func TestDeletedProxyNeverFallsBackToDirect(t *testing.T) {
	s, _ := Open(filepath.Join(t.TempDir(), "outbound.json"))
	v, err := s.Save(Proxy{Name: "a", Scheme: "socks5", Address: "127.0.0.1:1080"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(v.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Transport(v.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
	if _, err := s.Transport(""); err != nil {
		t.Fatal(err)
	}
}

func TestSocks5(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	greeting := make(chan byte, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		b := make([]byte, 1)
		_, _ = io.ReadFull(c, b)
		greeting <- b[0]
	}()
	s, _ := Open(filepath.Join(t.TempDir(), "outbound.json"))
	if _, err := s.Test(t.Context(), Proxy{Name: "a", Scheme: "socks5", Address: l.Addr().String()}); err == nil {
		t.Fatal("连接被关闭应当报错")
	}
	if got := <-greeting; got != 5 {
		t.Fatalf("应使用 SOCKS5 握手，实际首字节 %d", got)
	}
}

func TestRejectsInvalid(t *testing.T) {
	s, _ := Open(filepath.Join(t.TempDir(), "outbound.json"))
	for _, p := range []Proxy{
		{Name: "", Scheme: "http", Address: "a:1"}, {Name: "a", Scheme: "ftp", Address: "a:1"},
		{Name: "a", Scheme: "http", Address: "a"}, {Name: "a", Scheme: "http", Address: "a:0"},
		{Name: "a", Scheme: "http", Address: "u:p@a:1"}, {Name: "a", Scheme: "http", Address: "http://a:1"},
	} {
		if _, err := s.Save(p); err == nil {
			t.Errorf("应拒绝 %+v", p)
		}
	}
}
