package main

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"strconv"
)

// webPorts 是网页中保存的访问端口；零值 Port 表示沿用启动参数 -listen 的端口。
type webPorts struct {
	Port int `json:"port,omitempty"`
}

func loadWebPorts(path string) (webPorts, error) {
	var p webPorts
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return p, nil
	}
	if err != nil {
		return p, err
	}
	err = json.Unmarshal(data, &p)
	return p, err
}

func (a *webApp) webPortRoutes(mux *http.ServeMux) {
	view := func() map[string]any {
		out := map[string]any{"csrf": a.csrf, "supported": a.mgmt != nil}
		if a.mgmt != nil {
			out["port"] = a.mgmt.Port()
		}
		return out
	}
	mux.HandleFunc("GET /api/web-ports", func(w http.ResponseWriter, _ *http.Request) {
		writeRuleJSON(w, http.StatusOK, view())
	})
	mux.HandleFunc("PUT /api/web-ports", func(w http.ResponseWriter, r *http.Request) {
		if !a.allowMutation(w, r) {
			return
		}
		fail := func(msg string) { writeRuleJSON(w, http.StatusBadRequest, map[string]string{"error": msg}) }
		if a.mgmt == nil {
			fail("当前运行方式不支持在网页修改访问端口")
			return
		}
		var body struct {
			Port int `json:"port"`
		}
		if !decodeWebJSON(w, r, &body) || body.Port < 1 || body.Port > 65535 {
			fail("端口应在 1-65535")
			return
		}
		old := a.mgmt.Port()
		if err := a.mgmt.Apply(body.Port); err != nil {
			fail(err.Error())
			return
		}
		data, _ := json.Marshal(webPorts{Port: body.Port})
		if err := writeAtomic(a.webPortsPath, data, 0o600); err != nil {
			_ = a.mgmt.Apply(old)
			fail("保存端口设置失败")
			return
		}
		writeRuleJSON(w, http.StatusOK, view())
	})
}

// allowedHost 判断请求的 Host 是否就是管理地址；使用默认端口时浏览器会省略端口号。
func (a *webApp) allowedHost(host string) bool {
	want := a.listenHost()
	if host == want {
		return true
	}
	if a.mgmt == nil {
		return false
	}
	ip, port, err := net.SplitHostPort(want)
	if err != nil || port != strconv.Itoa(443) {
		return false
	}
	full := net.JoinHostPort(ip, port)
	return host == full[:len(full)-len(":443")]
}

func (a *webApp) listenHost() string {
	if a.mgmt != nil {
		return a.mgmt.Addr()
	}
	return a.host
}
