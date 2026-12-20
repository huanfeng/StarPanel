package main

import (
	_ "embed"
	"errors"
	"io"
	"net/http"

	"starpanel/internal/proxy"
)

//go:embed proxy.html
var proxyHTML string

//go:embed proxy.js
var proxyJS string

func (a *webApp) proxyRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /proxy", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, proxyHTML)
	})
	mux.HandleFunc("GET /proxy.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = io.WriteString(w, proxyJS)
	})
	mux.HandleFunc("GET /api/proxy", func(w http.ResponseWriter, _ *http.Request) {
		m := a.proxyM()
		if m == nil {
			writeRuleJSON(w, http.StatusOK, map[string]any{"csrf": a.csrf, "settings": proxy.Settings{}, "status": proxy.Status{Listeners: []proxy.ListenerStatus{}}, "sites": []proxy.View{}, "disabled": true})
			return
		}
		writeRuleJSON(w, http.StatusOK, struct {
			CSRF     string         `json:"csrf"`
			Settings proxy.Settings `json:"settings"`
			Status   proxy.Status   `json:"status"`
			Sites    []proxy.View   `json:"sites"`
		}{a.csrf, m.Settings(), m.Status(), m.List()})
	})
	mux.HandleFunc("PUT /api/proxy/settings", a.proxySettings)
	mux.HandleFunc("POST /api/proxy/reload", a.proxySettings)
	mux.HandleFunc("POST /api/proxy/sites", a.proxySite)
	mux.HandleFunc("PUT /api/proxy/sites/{id}", a.proxySite)
	mux.HandleFunc("PATCH /api/proxy/sites/{id}", a.proxySite)
	mux.HandleFunc("DELETE /api/proxy/sites/{id}", a.proxySite)
	mux.HandleFunc("GET /api/proxy/logs", func(w http.ResponseWriter, _ *http.Request) {
		m := a.proxyM()
		if m == nil {
			featureOff(w)
			return
		}
		writeRuleJSON(w, http.StatusOK, map[string]any{"events": m.Logs()})
	})
}

func (a *webApp) proxySettings(w http.ResponseWriter, r *http.Request) {
	if !a.allowMutation(w, r) {
		return
	}
	m := a.proxyM()
	if m == nil {
		featureOff(w)
		return
	}
	if r.Method == http.MethodPost { // reload
		m.Reload()
		writeRuleJSON(w, http.StatusOK, map[string]any{"status": m.Status()})
		return
	}
	var settings proxy.Settings
	if !decodeWebJSON(w, r, &settings) {
		writeRuleJSON(w, http.StatusBadRequest, map[string]string{"error": "设置 JSON 无效"})
		return
	}
	status, err := m.SetSettings(settings)
	if err != nil {
		writeRuleJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeRuleJSON(w, http.StatusOK, map[string]any{"settings": m.Settings(), "status": status})
}

func (a *webApp) proxySite(w http.ResponseWriter, r *http.Request) {
	if !a.allowMutation(w, r) {
		return
	}
	m := a.proxyM()
	if m == nil {
		featureOff(w)
		return
	}
	id := r.PathValue("id")
	var view proxy.View
	var err error
	switch r.Method {
	case http.MethodDelete:
		if err = m.Delete(id); err == nil {
			writeRuleJSON(w, http.StatusOK, map[string]any{})
			return
		}
	case http.MethodPatch:
		var body struct {
			Enabled *bool `json:"enabled"`
		}
		if !decodeWebJSON(w, r, &body) || body.Enabled == nil {
			writeRuleJSON(w, http.StatusBadRequest, map[string]string{"error": "请求内容无效"})
			return
		}
		view, err = m.SetEnabled(id, *body.Enabled)
	default:
		var site proxy.Site
		if !decodeWebJSON(w, r, &site) {
			writeRuleJSON(w, http.StatusBadRequest, map[string]string{"error": "站点 JSON 无效"})
			return
		}
		if r.Method == http.MethodPut {
			view, err = m.Update(id, site)
		} else {
			view, err = m.Create(site)
		}
	}
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, proxy.ErrNotFound) {
			status = http.StatusNotFound
		}
		writeRuleJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	writeRuleJSON(w, http.StatusOK, view)
}
