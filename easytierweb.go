package main

import (
	"errors"
	"net/http"
	"time"

	"starpanel/internal/easytier"
)

func (a *webApp) easytierM() *easytier.Manager {
	a.featMu.RLock()
	defer a.featMu.RUnlock()
	return a.easytier
}

// easytierHandler 统一处理功能关闭、写操作校验和错误状态码。
func (a *webApp) easytierHandler(run func(*easytier.Manager, http.ResponseWriter, *http.Request) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && !a.allowMutation(w, r) {
			return
		}
		m := a.easytierM()
		if m == nil {
			featureOff(w)
			return
		}
		result, err := run(m, w, r)
		if err != nil {
			status := http.StatusBadRequest
			switch {
			case errors.Is(err, easytier.ErrNotFound):
				status = http.StatusNotFound
			case errors.Is(err, easytier.ErrConflict):
				status = http.StatusConflict
			}
			writeRuleJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		writeRuleJSON(w, http.StatusOK, result)
	}
}

var errEasytierBody = errors.New("请求内容无效")

type easytierDraft struct {
	Name string         `json:"name"`
	Rev  int            `json:"rev"`
	TOML string         `json:"toml"`
	Form *easytier.Form `json:"form"`
}

func (a *webApp) easytierRoutes(mux *http.ServeMux) {
	type manager = easytier.Manager
	ok := map[string]any{}
	mux.HandleFunc("GET /api/easytier", func(w http.ResponseWriter, _ *http.Request) {
		m := a.easytierM()
		if m == nil {
			writeRuleJSON(w, http.StatusOK, map[string]any{"csrf": a.csrf, "disabled": true, "configs": []easytier.View{}})
			return
		}
		writeRuleJSON(w, http.StatusOK, map[string]any{"csrf": a.csrf, "program": m.Program(), "configs": m.List()})
	})
	mux.HandleFunc("POST /api/easytier/program/install", a.easytierHandler(func(m *manager, _ http.ResponseWriter, _ *http.Request) (any, error) {
		return ok, m.Install()
	}))
	mux.HandleFunc("PUT /api/easytier/program/settings", a.easytierHandler(func(m *manager, w http.ResponseWriter, r *http.Request) (any, error) {
		var body struct {
			Mirror string `json:"mirror"`
			Proxy  string `json:"proxy"`
		}
		if !decodeWebJSON(w, r, &body) {
			return nil, errEasytierBody
		}
		return ok, m.SetDownload(body.Mirror, body.Proxy)
	}))
	mux.HandleFunc("POST /api/easytier/program/upload", a.easytierHandler(func(m *manager, w http.ResponseWriter, r *http.Request) (any, error) {
		// 安装包约 25 MB，慢速网络上传会超过服务器的默认读取时限。
		_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(10 * time.Minute))
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(11 * time.Minute))
		return ok, m.Upload(r.Body)
	}))
	// 校验草稿，并在表单与 TOML 之间转换：带 form 时先把表单写入 toml。
	mux.HandleFunc("POST /api/easytier/check", a.easytierHandler(func(m *manager, w http.ResponseWriter, r *http.Request) (any, error) {
		var draft easytierDraft
		if !decodeWebJSON(w, r, &draft) {
			return nil, errEasytierBody
		}
		text, err := draft.text()
		if err != nil {
			return nil, err
		}
		form, warnings, err := m.Check(r.Context(), text)
		return map[string]any{"toml": text, "form": form, "warnings": warnings}, err
	}))
	// 只转换不校验，供编辑中途切换「表单 / 源码」。
	mux.HandleFunc("POST /api/easytier/convert", a.easytierHandler(func(_ *manager, w http.ResponseWriter, r *http.Request) (any, error) {
		var draft easytierDraft
		if !decodeWebJSON(w, r, &draft) {
			return nil, errEasytierBody
		}
		text, err := draft.text()
		if err != nil {
			return nil, err
		}
		form, err := easytier.ParseForm(text)
		return map[string]any{"toml": text, "form": form}, err
	}))
	save := a.easytierHandler(func(m *manager, w http.ResponseWriter, r *http.Request) (any, error) {
		var draft easytierDraft
		if !decodeWebJSON(w, r, &draft) {
			return nil, errEasytierBody
		}
		text, err := draft.text()
		if err != nil {
			return nil, err
		}
		if id := r.PathValue("id"); id != "" {
			return m.Update(r.Context(), id, draft.Rev, draft.Name, text)
		}
		return m.Create(r.Context(), draft.Name, text)
	})
	mux.HandleFunc("POST /api/easytier/configs", save)
	mux.HandleFunc("PUT /api/easytier/configs/{id}", save)
	mux.HandleFunc("PATCH /api/easytier/configs/{id}", a.easytierHandler(func(m *manager, w http.ResponseWriter, r *http.Request) (any, error) {
		var body struct {
			Enabled *bool `json:"enabled"`
		}
		if !decodeWebJSON(w, r, &body) || body.Enabled == nil {
			return nil, errEasytierBody
		}
		return m.SetEnabled(r.PathValue("id"), *body.Enabled)
	}))
	mux.HandleFunc("DELETE /api/easytier/configs/{id}", a.easytierHandler(func(m *manager, _ http.ResponseWriter, r *http.Request) (any, error) {
		return ok, m.Delete(r.PathValue("id"))
	}))
	// 默认遮盖密钥，只有显式带 secrets=1 才返回原文。
	mux.HandleFunc("GET /api/easytier/configs/{id}/source", a.easytierHandler(func(m *manager, w http.ResponseWriter, r *http.Request) (any, error) {
		w.Header().Set("Cache-Control", "no-store")
		return m.Source(r.PathValue("id"), r.URL.Query().Get("secrets") == "1")
	}))
	mux.HandleFunc("GET /api/easytier/configs/{id}/export", a.easytierHandler(func(m *manager, w http.ResponseWriter, r *http.Request) (any, error) {
		w.Header().Set("Cache-Control", "no-store")
		return m.Export(r.PathValue("id"), r.URL.Query().Get("format"), r.URL.Query().Get("secrets") == "1")
	}))
	mux.HandleFunc("GET /api/easytier/configs/{id}/devices", a.easytierHandler(func(m *manager, _ http.ResponseWriter, r *http.Request) (any, error) {
		return m.Devices(r.Context(), r.PathValue("id"))
	}))
	// 生成新设备的配置；返回内容含网络密钥。
	mux.HandleFunc("POST /api/easytier/configs/{id}/devices", a.easytierHandler(func(m *manager, w http.ResponseWriter, r *http.Request) (any, error) {
		var body easytier.DeviceRequest
		if !decodeWebJSON(w, r, &body) {
			return nil, errEasytierBody
		}
		w.Header().Set("Cache-Control", "no-store")
		return m.AddDevice(r.Context(), r.PathValue("id"), body)
	}))
	mux.HandleFunc("DELETE /api/easytier/configs/{id}/devices/{hostname}", a.easytierHandler(func(m *manager, _ http.ResponseWriter, r *http.Request) (any, error) {
		return ok, m.RemoveDevice(r.PathValue("id"), r.PathValue("hostname"))
	}))
	mux.HandleFunc("GET /api/easytier/configs/{id}/status", a.easytierHandler(func(m *manager, _ http.ResponseWriter, r *http.Request) (any, error) {
		return m.Status(r.Context(), r.PathValue("id"))
	}))
	mux.HandleFunc("GET /api/easytier/configs/{id}/logs", a.easytierHandler(func(m *manager, _ http.ResponseWriter, r *http.Request) (any, error) {
		events, err := m.Logs(r.Context(), r.PathValue("id"))
		return map[string]any{"events": events}, err
	}))
}

func (d easytierDraft) text() (string, error) {
	if d.Form == nil {
		return d.TOML, nil
	}
	return easytier.ApplyForm(d.TOML, *d.Form)
}
