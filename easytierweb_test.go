package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"starpanel/internal/easytier"
)

func TestEasytierAPI(t *testing.T) {
	app := &webApp{host: "127.0.0.1:8789", csrf: "token"}
	mux := http.NewServeMux()
	app.easytierRoutes(mux)
	call := func(method, path, body string, csrf bool) (int, string) {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if csrf {
			r.Header.Set("X-CSRF-Token", "token")
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	if code, body := call("GET", "/api/easytier", "", false); code != 200 || !strings.Contains(body, `"disabled":true`) {
		t.Fatalf("关闭时: %d %s", code, body)
	}
	if code, _ := call("POST", "/api/easytier/configs", `{}`, true); code != http.StatusConflict {
		t.Fatalf("关闭时写入: %d", code)
	}
	dir := t.TempDir()
	m, err := easytier.Open(context.Background(), easytier.Options{Path: filepath.Join(dir, "a.json"), Dir: filepath.Join(dir, "a")})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	app.easytier = m
	form := `{"name":"office","toml":"","form":{"hostname":"","network_name":"demo","network_secret":"topsecret","dhcp":true,"ipv4":"","listeners":[],"peers":["tcp://a.example.com:11010"],"proxy_networks":[],"port_forwards":[],"no_tun":false,"private_mode":true}}`
	if code, _ := call("POST", "/api/easytier/configs", form, false); code != http.StatusForbidden {
		t.Fatalf("缺少 CSRF 应拒绝: %d", code)
	}
	code, body := call("POST", "/api/easytier/configs", form, true)
	var view easytier.View
	if err := json.Unmarshal([]byte(body), &view); code != 200 || err != nil || strings.Contains(body, "topsecret") {
		t.Fatalf("创建: %d %s", code, body)
	}
	base := "/api/easytier/configs/" + view.ID
	for path, secret := range map[string]bool{
		"/api/easytier": false, base + "/source": false, base + "/source?secrets=1": true,
		base + "/export?format=compose": false, base + "/export?format=toml&secrets=1": true,
	} {
		if code, body := call("GET", path, "", false); code != 200 || strings.Contains(body, "topsecret") != secret {
			t.Errorf("%s: %d 含密钥=%v", path, code, !secret)
		}
	}
	if code, _ := call("PUT", base, strings.Replace(form, `"toml"`, `"rev":99,"toml"`, 1), true); code != http.StatusConflict {
		t.Errorf("版本冲突: %d", code)
	}
	if code, _ := call("GET", "/api/easytier/configs/none/source", "", false); code != http.StatusNotFound {
		t.Errorf("不存在: %d", code)
	}
}
