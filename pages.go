package main

import (
	_ "embed"
	"io"
	"net/http"
)

//go:embed certs.html
var certsHTML string

//go:embed certs.js
var certsJS string

//go:embed settings.html
var settingsHTML string

//go:embed settings.js
var settingsJS string

// 页面 HTML 里的侧边栏占位符在启动时一次性替换为对应当前页的菜单（见 sidebar.go）。
func init() {
	traversalHTML = withSidebar(traversalHTML, "/traversal")
	forwardHTML = withSidebar(forwardHTML, "/forward")
	ddnsHTML = withSidebar(ddnsHTML, "/ddns")
	proxyHTML = withSidebar(proxyHTML, "/proxy")
	overviewHTML = withSidebar(overviewHTML, "/")
	certsHTML = withSidebar(certsHTML, "/certs")
	settingsHTML = withSidebar(settingsHTML, "/settings")
}

func servePage(content, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", contentType)
		_, _ = io.WriteString(w, content)
	}
}

// pageRoutes 注册证书页与设置页。
func pageRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /certs", servePage(certsHTML, "text/html; charset=utf-8"))
	mux.HandleFunc("GET /certs.js", servePage(certsJS, "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /settings", servePage(settingsHTML, "text/html; charset=utf-8"))
	mux.HandleFunc("GET /settings.js", servePage(settingsJS, "text/javascript; charset=utf-8"))
}
