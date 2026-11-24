package main

import (
	_ "embed"
	"errors"
	"io"
	"net/http"
	"slices"

	"easypanel/internal/stunconfig"
)

//go:embed stun.html
var stunHTML string

//go:embed stun-settings.js
var stunSettingsJS string

func (a *webApp) stunRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /stun", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, stunHTML)
	})
	mux.HandleFunc("GET /stun-settings.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = io.WriteString(w, stunSettingsJS)
	})
	mux.HandleFunc("GET /api/stun", func(w http.ResponseWriter, _ *http.Request) {
		a.writeSTUNSettings(w, a.stunSettings.Snapshot())
	})
	mux.HandleFunc("PUT /api/stun", a.stunMutation)
	mux.HandleFunc("POST /api/stun/{protocol}/refresh", a.stunMutation)
}

func (a *webApp) stunMutation(w http.ResponseWriter, r *http.Request) {
	if !a.allowMutation(w, r) {
		return
	}
	before := a.stunSettings.Snapshot()
	var snapshot stunconfig.Snapshot
	var err error
	status := http.StatusBadRequest
	if r.Method == http.MethodPut {
		var cfg *stunconfig.Config
		if !decodeWebJSON(w, r, &cfg) || cfg == nil {
			writeRuleJSON(w, status, map[string]string{"error": "STUN 配置 JSON 无效"})
			return
		}
		snapshot, err = a.stunSettings.Set(*cfg)
	} else {
		snapshot, err = a.stunSettings.Refresh(r.Context(), r.PathValue("protocol"))
		if !errors.Is(err, stunconfig.ErrProtocol) {
			status = http.StatusBadGateway
		}
	}
	if err != nil {
		writeRuleJSON(w, status, map[string]string{"error": err.Error()})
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
	if a.rules != nil {
		if !slices.Equal(before.EffectiveTCPServers, after.EffectiveTCPServers) {
			a.rules.RefreshDefaultServers("tcp")
		}
		if !slices.Equal(before.EffectiveUDPServers, after.EffectiveUDPServers) {
			a.rules.RefreshDefaultServers("udp")
		}
	}
}
