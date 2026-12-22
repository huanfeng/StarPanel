package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"starpanel/internal/outbound"
	"starpanel/internal/stunconfig"
)

func TestOutboundProxyAPI(t *testing.T) {
	proxyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Host != "list.invalid" {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "stun.example.com:3478\n")
	}))
	defer proxyServer.Close()
	dir := t.TempDir()
	proxies, err := outbound.Open(filepath.Join(dir, "outbound.json"))
	if err != nil {
		t.Fatal(err)
	}
	settings, err := stunconfig.Open(filepath.Join(dir, "stun.json"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	settings.Transport = proxies.Transport
	app := &webApp{host: "127.0.0.1:8789", csrf: "token", outbound: proxies, stunSettings: settings}
	mux := http.NewServeMux()
	app.outboundRoutes(mux)
	app.stunRoutes(mux)
	call := func(method, path, body, csrf string) (int, string) {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("X-CSRF-Token", csrf)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	draft := `{"name":"家用","scheme":"http","address":"` + strings.TrimPrefix(proxyServer.URL, "http://") + `","username":"u","password":"topsecret"}`
	if code, _ := call("POST", "/api/proxies", draft, ""); code != http.StatusForbidden {
		t.Fatalf("缺少 CSRF 应拒绝: %d", code)
	}
	code, body := call("POST", "/api/proxies", draft, "token")
	var view outbound.View
	if err := json.Unmarshal([]byte(body), &view); code != 200 || err != nil || !view.PasswordSet {
		t.Fatalf("创建: %d %s", code, body)
	}
	if code, list := call("GET", "/api/proxies", "", ""); code != 200 || strings.Contains(body+list, "topsecret") {
		t.Fatalf("接口不应返回密码: %d %s", code, list)
	}
	// list.invalid 无法直接解析，能拿到列表说明确实经过了代理。
	if code, body := call("POST", "/api/stun/udp/fetch", `{"url":"http://list.invalid/a.txt","proxy":"`+view.ID+`"}`, "token"); code != 200 || !strings.Contains(body, "stun.example.com:3478") {
		t.Fatalf("经代理导入: %d %s", code, body)
	}
	if code, body := call("PUT", "/api/stun", `{"tcp_servers":[],"udp_servers":[],"feed_proxy":"`+view.ID+`"}`, "token"); code != 200 || !strings.Contains(body, view.ID) {
		t.Fatalf("保存选择: %d %s", code, body)
	}
	if code, body := call("DELETE", "/api/proxies/"+view.ID, "", "token"); code != 200 {
		t.Fatalf("删除: %d %s", code, body)
	}
	if code, body := call("POST", "/api/stun/udp/fetch", `{"url":"http://list.invalid/a.txt"}`, "token"); code != 400 || !strings.Contains(body, "重新选择") {
		t.Fatalf("代理删除后应提示重新选择: %d %s", code, body)
	}
}
