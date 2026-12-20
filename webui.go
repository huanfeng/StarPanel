package main

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

// 新版前端（web/，基于 @star/ui 的 React 单页应用）构建到 web/dist 后嵌入二进制。
// 迁移期间挂在 spaPrefix 下，与旧页面并存；全部页面迁移完成后改为根路径。
//
//go:embed all:web/dist
var webDist embed.FS

const spaPrefix = "/next/"

func isSPAPath(p string) bool {
	return p == strings.TrimSuffix(spaPrefix, "/") || strings.HasPrefix(p, spaPrefix)
}

// spaHandler 提供构建产物：带哈希的 assets/ 长期缓存；其他路径（前端路由）一律返回 index.html。
func spaHandler() http.Handler {
	dist, err := fs.Sub(webDist, "web/dist")
	if err != nil {
		panic(err)
	}
	index, _ := fs.ReadFile(dist, "index.html")
	files := http.FileServerFS(dist)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == strings.TrimSuffix(spaPrefix, "/") {
			http.Redirect(w, r, spaPrefix, http.StatusMovedPermanently)
			return
		}
		name := strings.TrimPrefix(path.Clean(r.URL.Path), strings.TrimSuffix(spaPrefix, "/"))
		name = strings.TrimPrefix(name, "/")
		if name != "" && name != "index.html" {
			if info, err := fs.Stat(dist, name); err == nil && !info.IsDir() {
				if strings.HasPrefix(name, "assets/") {
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				}
				r2 := r.Clone(r.Context())
				r2.URL.Path = "/" + name
				files.ServeHTTP(w, r2)
				return
			}
		}
		if len(index) == 0 {
			http.Error(w, "新版前端尚未构建：cd web && pnpm install && pnpm build", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(index)
	})
}
