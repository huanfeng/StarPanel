package main

import (
	"errors"
	"net/http"

	"starpanel/internal/outbound"
)

func (a *webApp) outboundRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/proxies", func(w http.ResponseWriter, _ *http.Request) {
		writeRuleJSON(w, http.StatusOK, map[string]any{"csrf": a.csrf, "proxies": a.outbound.List()})
	})
	write := func(run func(r *http.Request, p outbound.Proxy) (any, error)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !a.allowMutation(w, r) {
				return
			}
			var p outbound.Proxy
			if r.Method != http.MethodDelete && !decodeWebJSON(w, r, &p) {
				writeRuleJSON(w, http.StatusBadRequest, map[string]string{"error": "请求内容无效"})
				return
			}
			if id := r.PathValue("id"); id != "" {
				p.ID = id
			}
			result, err := run(r, p)
			if err != nil {
				status := http.StatusBadRequest
				if errors.Is(err, outbound.ErrNotFound) {
					status = http.StatusNotFound
				}
				writeRuleJSON(w, status, map[string]string{"error": err.Error()})
				return
			}
			writeRuleJSON(w, http.StatusOK, result)
		}
	}
	mux.HandleFunc("POST /api/proxies", write(func(_ *http.Request, p outbound.Proxy) (any, error) {
		p.ID = ""
		return a.outbound.Save(p)
	}))
	mux.HandleFunc("PUT /api/proxies/{id}", write(func(_ *http.Request, p outbound.Proxy) (any, error) { return a.outbound.Save(p) }))
	mux.HandleFunc("DELETE /api/proxies/{id}", write(func(_ *http.Request, p outbound.Proxy) (any, error) {
		return map[string]any{}, a.outbound.Delete(p.ID)
	}))
	// 测试草稿：带 id 且没有 password 时使用已保存的密码。
	mux.HandleFunc("POST /api/proxies/test", write(func(r *http.Request, p outbound.Proxy) (any, error) {
		elapsed, err := a.outbound.Test(r.Context(), p)
		return map[string]any{"elapsed_ms": elapsed.Milliseconds()}, err
	}))
}
