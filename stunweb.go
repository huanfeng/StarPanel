package main

import (
	"errors"
	"net/http"
	"slices"

	"starpanel/internal/outbound"
	"starpanel/internal/stunconfig"
)

func (a *webApp) stunRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/stun", func(w http.ResponseWriter, _ *http.Request) {
		a.writeSTUNSettings(w, a.stunSettings.Snapshot())
	})
	mux.HandleFunc("PUT /api/stun", a.stunMutation)
	mux.HandleFunc("POST /api/stun/{protocol}/fetch", a.stunFetch)
}

// stunFetch 下载在线列表的前几项交给页面填入文本框，由用户确认后再保存。
func (a *webApp) stunFetch(w http.ResponseWriter, r *http.Request) {
	if !a.allowMutation(w, r) {
		return
	}
	// 可选的 {"url": "…", "proxy": "…"}：试用页面上尚未保存的地址和代理；不带时用已保存的设置。
	var body struct {
		URL   string  `json:"url"`
		Proxy *string `json:"proxy"`
	}
	if r.ContentLength != 0 && !decodeWebJSON(w, r, &body) {
		writeRuleJSON(w, http.StatusBadRequest, map[string]string{"error": "请求内容无效"})
		return
	}
	servers, err := a.stunSettings.Fetch(r.Context(), r.PathValue("protocol"), body.URL, body.Proxy)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, stunconfig.ErrProtocol) || errors.Is(err, stunconfig.ErrFeedURL) || errors.Is(err, outbound.ErrNotFound) {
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
