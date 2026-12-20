package main

import (
	"context"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"starpanel/internal/publish"
	"starpanel/internal/rules"
)

//go:embed traversal.html
var traversalHTML string

//go:embed forward.html
var forwardHTML string

//go:embed rules.js
var rulesJS string

func (a *webApp) ruleRoutes(mux *http.ServeMux) {
	page := func(html string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, html)
		}
	}
	mux.HandleFunc("GET /traversal", page(traversalHTML))
	mux.HandleFunc("GET /forward", page(forwardHTML))
	// 旧地址：规则页已拆分为穿透与转发，/ 现在是概览。
	mux.HandleFunc("GET /rules", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/traversal", http.StatusMovedPermanently)
	})
	mux.HandleFunc("GET /rules.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = io.WriteString(w, rulesJS)
	})
	mux.HandleFunc("GET /api/rules", func(w http.ResponseWriter, _ *http.Request) {
		m := a.rulesM()
		if m == nil {
			writeRuleJSON(w, http.StatusOK, map[string]any{"csrf": a.csrf, "rules": []rules.View{}, "interfaces": []rules.Interface{}, "disabled": true})
			return
		}
		writeRuleJSON(w, http.StatusOK, struct {
			CSRF          string                  `json:"csrf"`
			Rules         []rules.View            `json:"rules"`
			Interfaces    []rules.Interface       `json:"interfaces"`
			GlobalWebhook rules.GlobalWebhookView `json:"global_webhook"`
		}{a.csrf, m.List(), rules.Interfaces(), m.GlobalWebhook()})
	})
	mux.HandleFunc("PUT /api/webhook-global", a.globalWebhook)
	mux.HandleFunc("POST /api/rules", a.ruleMutation)
	mux.HandleFunc("PUT /api/rules/{id}", a.ruleMutation)
	mux.HandleFunc("PATCH /api/rules/{id}", a.ruleMutation)
	mux.HandleFunc("DELETE /api/rules/{id}", a.ruleMutation)
	mux.HandleFunc("POST /api/rules/{id}/check", a.ruleMutation)
	mux.HandleFunc("GET /api/rules/{id}/logs", a.ruleLogs)
	testSlots := make(chan struct{}, 2)
	mux.HandleFunc("POST /api/rules/webhook/test", func(w http.ResponseWriter, r *http.Request) {
		a.testRuleWebhook(w, r, testSlots)
	})
}

// globalWebhook 保存全局 Webhook 模板；URL 为空表示清除。
func (a *webApp) globalWebhook(w http.ResponseWriter, r *http.Request) {
	if !a.allowMutation(w, r) {
		return
	}
	m := a.rulesM()
	if m == nil {
		featureOff(w)
		return
	}
	var next rules.GlobalWebhook
	if !decodeWebJSON(w, r, &next) {
		return
	}
	view, err := m.SetGlobalWebhook(next)
	if err != nil {
		writeRuleJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeRuleJSON(w, http.StatusOK, view)
}

func (a *webApp) ruleLogs(w http.ResponseWriter, r *http.Request) {
	m := a.rulesM()
	if m == nil {
		featureOff(w)
		return
	}
	events, err := m.Logs(r.PathValue("id"))
	if err != nil {
		writeRuleJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	if events == nil {
		events = []rules.Event{}
	}
	writeRuleJSON(w, http.StatusOK, struct {
		Events []rules.Event `json:"events"`
	}{events})
}

func (a *webApp) testRuleWebhook(w http.ResponseWriter, r *http.Request, slots chan struct{}) {
	if !a.allowMutation(w, r) {
		return
	}
	m := a.rulesM()
	if m == nil {
		featureOff(w)
		return
	}
	var draft struct {
		RuleID   string      `json:"rule_id"`
		Rule     *rules.Rule `json:"rule"`
		Endpoint string      `json:"endpoint"`
	}
	if !decodeWebJSON(w, r, &draft) || draft.Rule == nil {
		writeRuleJSON(w, http.StatusBadRequest, map[string]string{"error": "需要提供 Webhook 测试配置"})
		return
	}
	var endpoint netip.AddrPort
	if address := strings.TrimSpace(draft.Endpoint); address != "" {
		var err error
		endpoint, err = netip.ParseAddrPort(address)
		if err != nil || endpoint.Port() == 0 || endpoint.Addr().Zone() != "" {
			writeRuleJSON(w, http.StatusBadRequest, map[string]string{"error": "变量测试地址须为 IP:端口，IPv6 地址加方括号"})
			return
		}
	}
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	default:
		writeRuleJSON(w, http.StatusTooManyRequests, map[string]string{"error": "已有测试在运行，请等待测试结束"})
		return
	}
	// The test may use a longer timeout than the management server's normal
	// write deadline. Keep this exception scoped to the test route.
	const testLimit = (publish.MaxWebhookTimeout + 5) * time.Second
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(testLimit))
	ctx, cancel := context.WithTimeout(r.Context(), testLimit)
	defer cancel()
	stop := context.AfterFunc(a.ctx, cancel)
	defer stop()
	result, err := m.TestWebhook(ctx, draft.RuleID, *draft.Rule, endpoint)
	if errors.Is(err, rules.ErrNotFound) {
		writeRuleJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
	} else if err != nil && !result.Attempted {
		writeRuleJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
	} else {
		writeRuleJSON(w, http.StatusOK, result)
	}
}

func (a *webApp) ruleMutation(w http.ResponseWriter, r *http.Request) {
	if !a.allowMutation(w, r) {
		return
	}
	m := a.rulesM()
	if m == nil {
		featureOff(w)
		return
	}
	id := r.PathValue("id")
	var err error
	switch {
	case r.Method == http.MethodDelete:
		err = m.Delete(id)
		if err == nil {
			w.WriteHeader(http.StatusNoContent)
		}
	case r.Method == http.MethodPost && id != "":
		err = m.Check(id)
		if err == nil {
			w.WriteHeader(http.StatusAccepted)
		}
	case r.Method == http.MethodPatch:
		var patch struct {
			Enabled *bool `json:"enabled"`
		}
		if !decodeWebJSON(w, r, &patch) || patch.Enabled == nil {
			err = errors.New("需要提供启用状态")
			break
		}
		var view rules.View
		view, err = m.SetEnabled(id, *patch.Enabled)
		if err == nil {
			writeRuleJSON(w, http.StatusOK, view)
		}
	default:
		var rule rules.Rule
		if !decodeWebJSON(w, r, &rule) {
			err = errors.New("规则 JSON 无效")
			break
		}
		var view rules.View
		status := http.StatusOK
		if r.Method == http.MethodPut {
			view, err = m.Update(id, rule)
		} else {
			view, err = m.Create(rule)
			status = http.StatusCreated
		}
		if err == nil {
			writeRuleJSON(w, status, view)
		}
	}
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, rules.ErrNotFound) {
			status = http.StatusNotFound
		}
		writeRuleJSON(w, status, map[string]string{"error": err.Error()})
	}
}

func (a *webApp) allowMutation(w http.ResponseWriter, r *http.Request) bool {
	if a.csrf != "" && subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(a.csrf)) == 1 {
		return true
	}
	writeRuleJSON(w, http.StatusForbidden, map[string]string{"error": "请求校验失败，请刷新页面"})
	return false
}

func decodeWebJSON(w http.ResponseWriter, r *http.Request, value any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 512<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	return decoder.Decode(value) == nil && errors.Is(decoder.Decode(new(any)), io.EOF)
}

func writeRuleJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
