package main

import (
	"net/http"
	"time"

	"starpanel/internal/punch"
	"starpanel/internal/stun"
)

// 网络诊断的 JSON 接口，供新版前端使用；与 /diagnostics 页面和 POST /action 共用同一份状态与任务。

type diagnosticReport struct {
	Report      *stun.Report      `json:"report,omitempty"`
	CheckedAt   time.Time         `json:"checked_at,omitzero"`
	Responded   int               `json:"responded"`
	Endpoints   []string          `json:"endpoints"`
	Regions     map[string]string `json:"regions"`
	Verdict     string            `json:"verdict,omitempty"`
	DistinctIPs int               `json:"distinct_ips"`
	Picks       *diagnosticPicks  `json:"picks,omitempty"`
}

type diagnosticPicks struct {
	Custom  bool               `json:"custom"`
	Count   int                `json:"count"`
	Options []diagnosticOption `json:"options"`
}

type diagnosticOption struct {
	Address string `json:"address"`
	Checked bool   `json:"checked"`
}

func newDiagnosticReport(report *stun.Report, at time.Time, choices diagnosticChoices) diagnosticReport {
	view := diagnosticReport{Report: report, CheckedAt: at, Endpoints: []string{}, Regions: map[string]string{}}
	if report != nil {
		summary := summarizeSTUN(report)
		view.Responded, view.Verdict, view.DistinctIPs = summary.Responded, summary.Verdict, distinctObservedIPs(report)
		if summary.Endpoints != nil {
			view.Endpoints = summary.Endpoints
		}
		for _, endpoint := range summary.Endpoints {
			if region := endpointRegion(endpoint); region != "" {
				view.Regions[endpoint] = region
			}
		}
	}
	if choices.Protocol != "" {
		picks := &diagnosticPicks{Custom: choices.Custom, Count: choices.Count, Options: []diagnosticOption{}}
		for _, option := range choices.Options {
			picks.Options = append(picks.Options, diagnosticOption{option.Address, option.Checked})
		}
		view.Picks = picks
	}
	return view
}

func (a *webApp) diagnosticAPIRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/diagnostics", a.diagnosticState)
	mux.HandleFunc("POST /api/diagnostics/{action}", a.diagnosticAction)
}

func (a *webApp) diagnosticState(w http.ResponseWriter, _ *http.Request) {
	tcpChoices, udpChoices := a.diagnosticChoices()
	a.mu.Lock()
	state := a.state
	code := a.code
	a.mu.Unlock()
	regions := map[string]string{}
	addRegion := func(endpoint string) {
		if region := endpointRegion(endpoint); region != "" {
			regions[endpoint] = region
		}
	}
	type tcpMapping struct {
		Local     string    `json:"local_endpoint"`
		Mapped    string    `json:"mapped_endpoint,omitempty"`
		Observer  string    `json:"stun_server,omitempty"`
		Keepalive bool      `json:"keepalive"`
		Error     string    `json:"error,omitempty"`
		Checked   time.Time `json:"checked_at,omitzero"`
	}
	var mapping *tcpMapping
	if state.TCP != nil {
		mapping = &tcpMapping{Local: state.TCP.Local, Observer: state.TCP.Observer, Keepalive: state.TCP.Keepalive, Error: state.TCP.Error, Checked: state.TCP.Checked}
		if state.TCP.Mapped.IsValid() {
			mapping.Mapped = state.TCP.Mapped.String()
			addRegion(mapping.Mapped)
		}
	}
	var punchResult *punch.Result
	if state.Punch != nil {
		punchResult = state.Punch
		addRegion(punchResult.Public)
		addRegion(punchResult.Peer)
	}
	writeRuleJSON(w, http.StatusOK, map[string]any{
		"csrf":           a.csrf,
		"busy":           state.Busy,
		"code":           code,
		"rendezvous":     a.cfg.rendezvous != "",
		"verify":         a.cfg.verifyURL != "",
		"webhook":        a.cfg.webhook != "",
		"tcp_enabled":    a.cfg.tcp.Listen != "",
		"region_version": diagnosticRegionVersion,
		"udp":            newDiagnosticReport(state.Probe, state.ProbeAt, udpChoices),
		"tcp":            newDiagnosticReport(state.TCPProbe, state.TCPProbeAt, tcpChoices),
		"tcp_mapping":    mapping,
		"punch":          punchResult,
		"punch_error":    state.PunchError,
		"punch_webhook":  state.PunchWebhook,
		"https":          state.HTTPS,
		"https_error":    state.HTTPSError,
		"probe_webhook":  state.ProbeWebhook,
		"tcp_webhook":    state.TCPWebhook,
		"regions":        regions,
	})
}

// diagnosticAction：probe / probe-tcp / probe-config 启动检测，code 生成配对码，punch 开始双端测试。
func (a *webApp) diagnosticAction(w http.ResponseWriter, r *http.Request) {
	if !a.allowMutation(w, r) {
		return
	}
	var body struct {
		Protocol string   `json:"protocol"`
		Source   string   `json:"source"`
		Servers  []string `json:"servers"`
		Role     string   `json:"role"`
		Code     string   `json:"code"`
	}
	if r.ContentLength != 0 && !decodeWebJSON(w, r, &body) {
		writeRuleJSON(w, http.StatusBadRequest, map[string]string{"error": "请求内容无效"})
		return
	}
	busy := func() {
		writeRuleJSON(w, http.StatusConflict, map[string]string{"error": "已有另一项任务在运行，本次未启动。当前任务结束后可以重试。"})
	}
	switch action := r.PathValue("action"); action {
	case "probe", "probe-tcp", "probe-config":
		conflict, err := a.runDiagnostic(action, body.Protocol, body.Source, body.Servers)
		if err != nil {
			writeRuleJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if conflict {
			busy()
			return
		}
	case "code":
		code, err := punch.NewPairCode()
		if err != nil {
			writeRuleJSON(w, http.StatusInternalServerError, map[string]string{"error": "无法生成配对码"})
			return
		}
		a.mu.Lock()
		a.code = code
		a.mu.Unlock()
		writeRuleJSON(w, http.StatusOK, map[string]string{"code": code})
		return
	case "punch":
		if a.cfg.rendezvous == "" {
			writeRuleJSON(w, http.StatusBadRequest, map[string]string{"error": "启动时没有配置 -rendezvous"})
			return
		}
		if body.Role != "A" && body.Role != "B" {
			writeRuleJSON(w, http.StatusBadRequest, map[string]string{"error": "角色须为 A 或 B"})
			return
		}
		cfg := punch.Config{Server: a.cfg.rendezvous, AccessKey: a.cfg.accessKey, Role: body.Role, PairCode: body.Code}
		if a.start(punchJob, func() { a.testPunch(cfg) }) != "" {
			busy()
			return
		}
	default:
		writeRuleJSON(w, http.StatusNotFound, map[string]string{"error": "未知的诊断操作"})
		return
	}
	a.mu.Lock()
	label := a.state.Busy
	a.mu.Unlock()
	writeRuleJSON(w, http.StatusAccepted, map[string]string{"busy": label})
}
