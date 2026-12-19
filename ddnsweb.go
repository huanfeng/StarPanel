package main

import (
	"context"
	_ "embed"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"time"

	"easypanel/internal/ddns"
	"easypanel/internal/publish"
)

//go:embed ddns.html
var ddnsHTML string

//go:embed ddns.js
var ddnsJS string

//go:embed ddns-accounts.js
var ddnsAccountsJS string

// ddnsRuleEndpoints 把规则当前的公网映射提供给 DDNS 作为 IP 来源。
// 规则已启用且公网验证通过（reachable）时标记为 Verified；配置了公网探针时标记为 Probed，
// DDNS 只对配了探针的规则要求验证通过。
func (a *webApp) ddnsRuleEndpoints() []ddns.RuleEndpoint {
	m := a.rulesM()
	if m == nil {
		return nil
	}
	views := m.List()
	result := make([]ddns.RuleEndpoint, 0, len(views))
	for _, view := range views {
		item := ddns.RuleEndpoint{ID: view.Rule.ID, Name: view.Rule.Name,
			Probed: view.Rule.VerifyURL != "" && !view.Rule.VerifyDisabled}
		if mapped, err := netip.ParseAddrPort(view.Status.Mapped); err == nil && view.Rule.Enabled && publish.PublicEndpoint(mapped) {
			item.Address = mapped.String()
			item.Verified = view.Status.Phase == "reachable"
		}
		result = append(result, item)
	}
	return result
}

func (a *webApp) ddnsRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /ddns", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, ddnsHTML)
	})
	mux.HandleFunc("GET /ddns.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = io.WriteString(w, ddnsJS)
	})
	mux.HandleFunc("GET /api/ddns", func(w http.ResponseWriter, _ *http.Request) {
		m := a.ddnsM()
		if m == nil {
			writeRuleJSON(w, http.StatusOK, map[string]any{"csrf": a.csrf, "tasks": []ddns.View{}, "accounts": []ddns.PublicAccount{}, "interfaces": []ddns.NetInterface{}, "rules": []any{}, "disabled": true})
			return
		}
		type ruleItem struct {
			ID       string `json:"id"`
			Name     string `json:"name"`
			Address  string `json:"address"`
			Verified bool   `json:"verified"`
			Probed   bool   `json:"probed"`
		}
		rules := []ruleItem{}
		for _, r := range a.ddnsRuleEndpoints() {
			rules = append(rules, ruleItem{r.ID, r.Name, r.Address, r.Verified, r.Probed})
		}
		writeRuleJSON(w, http.StatusOK, struct {
			CSRF       string               `json:"csrf"`
			Tasks      []ddns.View          `json:"tasks"`
			Accounts   []ddns.PublicAccount `json:"accounts"`
			Interfaces []ddns.NetInterface  `json:"interfaces"`
			Rules      []ruleItem           `json:"rules"`
			HTTPURLs   map[string][]string  `json:"default_http_urls"`
		}{a.csrf, m.List(), m.Accounts(), ddns.SystemInterfaces(), rules,
			map[string][]string{"ipv4": ddns.DefaultHTTPURLs("ipv4"), "ipv6": ddns.DefaultHTTPURLs("ipv6")}})
	})
	mux.HandleFunc("GET /ddns-accounts.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = io.WriteString(w, ddnsAccountsJS)
	})
	mux.HandleFunc("POST /api/ddns/accounts", a.ddnsAccountMutation)
	mux.HandleFunc("PUT /api/ddns/accounts/{id}", a.ddnsAccountMutation)
	mux.HandleFunc("DELETE /api/ddns/accounts/{id}", a.ddnsAccountMutation)
	mux.HandleFunc("POST /api/ddns/accounts/{id}/check", a.ddnsAccountCheck)
	mux.HandleFunc("POST /api/ddns", a.ddnsMutation)
	mux.HandleFunc("PUT /api/ddns/{id}", a.ddnsMutation)
	mux.HandleFunc("PATCH /api/ddns/{id}", a.ddnsMutation)
	mux.HandleFunc("DELETE /api/ddns/{id}", a.ddnsMutation)
	mux.HandleFunc("POST /api/ddns/{id}/run", a.ddnsMutation)
	mux.HandleFunc("GET /api/ddns/{id}/logs", func(w http.ResponseWriter, r *http.Request) {
		m := a.ddnsM()
		if m == nil {
			featureOff(w)
			return
		}
		events, err := m.Logs(r.PathValue("id"))
		if err != nil {
			writeRuleJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		writeRuleJSON(w, http.StatusOK, map[string]any{"events": events})
	})
}

func (a *webApp) ddnsMutation(w http.ResponseWriter, r *http.Request) {
	if !a.allowMutation(w, r) {
		return
	}
	m := a.ddnsM()
	if m == nil {
		featureOff(w)
		return
	}
	id := r.PathValue("id")
	var view ddns.View
	var err error
	switch {
	case r.Method == http.MethodDelete:
		err = m.Delete(id)
		if err == nil {
			writeRuleJSON(w, http.StatusOK, map[string]any{})
			return
		}
	case r.Method == http.MethodPatch:
		var body struct {
			Enabled *bool `json:"enabled"`
		}
		if !decodeWebJSON(w, r, &body) || body.Enabled == nil {
			writeRuleJSON(w, http.StatusBadRequest, map[string]string{"error": "请求内容无效"})
			return
		}
		view, err = m.SetEnabled(id, *body.Enabled)
	case r.Method == http.MethodPost && id != "":
		if err = m.RunNow(id); err == nil {
			for _, v := range m.List() {
				if v.Task.ID == id {
					view = v
				}
			}
		}
	default:
		var task ddns.Task
		if !decodeWebJSON(w, r, &task) {
			writeRuleJSON(w, http.StatusBadRequest, map[string]string{"error": "任务 JSON 无效"})
			return
		}
		if r.Method == http.MethodPut {
			view, err = m.Update(id, task)
		} else {
			view, err = m.Create(task)
		}
	}
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, ddns.ErrNotFound) {
			status = http.StatusNotFound
		}
		writeRuleJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	writeRuleJSON(w, http.StatusOK, view)
}

func (a *webApp) ddnsAccountMutation(w http.ResponseWriter, r *http.Request) {
	if !a.allowMutation(w, r) {
		return
	}
	m := a.ddnsM()
	if m == nil {
		featureOff(w)
		return
	}
	id := r.PathValue("id")
	var account ddns.PublicAccount
	var err error
	if r.Method == http.MethodDelete {
		err = m.DeleteAccount(id)
	} else {
		var body ddns.Account
		if !decodeWebJSON(w, r, &body) {
			writeRuleJSON(w, http.StatusBadRequest, map[string]string{"error": "账号 JSON 无效"})
			return
		}
		if r.Method == http.MethodPut {
			account, err = m.UpdateAccount(id, body)
		} else {
			account, err = m.CreateAccount(body)
		}
	}
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, ddns.ErrAccountNotFound) {
			status = http.StatusNotFound
		}
		writeRuleJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	writeRuleJSON(w, http.StatusOK, account)
}

// ddnsAccountCheck 用账号凭据实际调用一次服务商接口，返回可访问的域名。
func (a *webApp) ddnsAccountCheck(w http.ResponseWriter, r *http.Request) {
	if !a.allowMutation(w, r) {
		return
	}
	m := a.ddnsM()
	if m == nil {
		featureOff(w)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	check, err := m.CheckAccount(ctx, r.PathValue("id"))
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, ddns.ErrAccountNotFound) {
			status = http.StatusNotFound
		}
		writeRuleJSON(w, status, map[string]any{"error": err.Error(), "zones": check.Zones})
		return
	}
	writeRuleJSON(w, http.StatusOK, check)
}
