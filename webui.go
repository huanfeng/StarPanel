package main

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

// 前端（web/，基于 @star/ui 的 React 单页应用）构建到 web/dist 后嵌入二进制，挂在根路径。
//
//go:embed all:web/dist
var webDist embed.FS

var spaDist = func() fs.FS {
	dist, err := fs.Sub(webDist, "web/dist")
	if err != nil {
		panic(err)
	}
	return dist
}()

// spaFile 返回请求路径对应的构建产物文件名（不含前导 /）；不是现成文件（前端路由）时返回空串。
func spaFile(p string) string {
	name := strings.TrimPrefix(path.Clean("/"+p), "/")
	if name == "" || name == "index.html" {
		return ""
	}
	if info, err := fs.Stat(spaDist, name); err == nil && !info.IsDir() {
		return name
	}
	return ""
}

// isPublicAsset 表示未登录也可以读取的路径：构建产物（脚本、样式、图标）不含任何数据，登录页本身也要用到。
func isPublicAsset(p string) bool {
	return p == "/favicon.ico" || spaFile(p) != ""
}

// spaHandler 提供构建产物：带哈希的 assets/ 长期缓存；其他路径（前端路由）一律返回 index.html。
func spaHandler() http.Handler {
	index, _ := fs.ReadFile(spaDist, "index.html")
	files := http.FileServerFS(spaDist)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeRuleJSON(w, http.StatusNotFound, map[string]string{"error": "接口不存在"})
			return
		}
		if name := spaFile(r.URL.Path); name != "" {
			if strings.HasPrefix(name, "assets/") {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			}
			r2 := r.Clone(r.Context())
			r2.URL.Path = "/" + name
			files.ServeHTTP(w, r2)
			return
		}
		if len(index) == 0 {
			http.Error(w, "前端尚未构建：cd web && pnpm install && pnpm build", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(index)
	})
}
