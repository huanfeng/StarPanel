package main

import (
	_ "embed"
	"errors"
	"io"
	"net/http"
	"slices"

	"easypanel/internal/stunconfig"
)

//go:embed stun-settings.js
var stunSettingsJS string

func (a *webApp) stunRoutes(mux *http.ServeMux) {
	// 旧地址：STUN 服务器设置已并入 STUN 穿透页的「设置」标签。
	mux.HandleFunc("GET /stun", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/traversal#settings", http.StatusMovedPermanently)
	})
	mux.HandleFunc("GET /stun-settings.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = io.WriteString(w, stunSettingsJS)
	})
	mux.HandleFunc("GET /api/stun", func(w http.ResponseWriter, _ *http.Request) {
		a.writeSTUNSettings(w, a.stunSettings.Snapshot())
	})
	mux.HandleFunc("PUT /api/stun", a.stunMutation)
	mux.HandleFunc("POST /api/stun/{protocol}/fetch", a.stunFetch)
}

// stunFetch 下载公共在线列表的前几项交给页面填入文本框，由用户确认后再保存。
func (a *webApp) stunFetch(w http.ResponseWriter, r *http.Request) {
	if !a.allowMutation(w, r) {
		return
	}
	servers, err := a.stunSettings.Fetch(r.Context(), r.PathValue("protocol"))
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, stunconfig.ErrProtocol) {
			status = http.StatusBadRequest
		}
		writeRuleJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	writeRuleJSON(w, http.StatusOK, map[string][]string{"servers": servers})
}

func (a *webApp) stunMutation(w http.ResponseWriter, r *http.Request) {
	if !a.allowMutation(w, r) {
		return
	}
	before := a.stunSettings.Snapshot()
	var cfg *stunconfig.Config
	if !decodeWebJSON(w, r, &cfg) || cfg == nil {
		writeRuleJSON(w, http.StatusBadRequest, map[string]string{"error": "STUN 配置 JSON 无效"})
		return
	}
	snapshot, err := a.stunSettings.Set(*cfg)
	if err != nil {
		writeRuleJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	a.applySTUNSettings(before, snapshot)
	a.writeSTUNSettings(w, snapshot)
}

func (a *webApp) writeSTUNSettings(w http.ResponseWriter, snapshot stunconfig.Snapshot) {
	writeRuleJSON(w, http.StatusOK, struct {
		CSRF string `json:"csrf"`
		stunconfig.Snapshot
	}{a.csrf, snapshot})
}

func (a *webApp) applySTUNSettings(before, after stunconfig.Snapshot) {
	if a.inheritedTCP != nil {
		a.stunApplyMu.Lock()
		a.inheritedTCP.SetServers(a.stunSettings.Servers("tcp"))
		a.stunApplyMu.Unlock()
	}
	if m := a.rulesM(); m != nil {
		if !slices.Equal(before.EffectiveTCPServers, after.EffectiveTCPServers) {
			m.RefreshDefaultServers("tcp")
		}
		if !slices.Equal(before.EffectiveUDPServers, after.EffectiveUDPServers) {
			m.RefreshDefaultServers("udp")
		}
	}
}
