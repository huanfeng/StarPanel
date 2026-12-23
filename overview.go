package main

import (
	"net/http"
	"runtime/debug"
	"strings"
	"time"

	"starpanel/internal/ddns"
	"starpanel/internal/rules"
)

const acmeExpiringSoon = 14 * 24 * time.Hour

type overviewSystem struct {
	Listen        string    `json:"listen"`
	TLS           string    `json:"tls"` // self-signed / custom / proxy / none
	UptimeSeconds int64     `json:"uptime_seconds"`
	Version       string    `json:"version"`
	Time          time.Time `json:"time"`
}

type overviewStunItem struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	Protocol     string    `json:"protocol"`
	Enabled      bool      `json:"enabled"`
	Phase        string    `json:"phase"`
	Mapped       string    `json:"mapped,omitempty"`
	Verification string    `json:"verification,omitempty"`
	Error        string    `json:"error,omitempty"`
	UpdatedAt    time.Time `json:"updated_at,omitzero"`
}

type overviewForwardItem struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	Enabled  bool   `json:"enabled"`
	Phase    string `json:"phase"`
	Listen   string `json:"listen"`
	Target   string `json:"target"`
	Error    string `json:"error,omitempty"`
}

type overviewRules struct {
	Enabled bool `json:"enabled"`
	STUN    *struct {
		Total   int                `json:"total"`
		Enabled int                `json:"enabled"`
		Public  int                `json:"public"`
		Observe int                `json:"observed"`
		Error   int                `json:"error"`
		Items   []overviewStunItem `json:"items"`
	} `json:"stun,omitempty"`
	Forward *struct {
		Total     int                   `json:"total"`
		Enabled   int                   `json:"enabled"`
		Listening int                   `json:"listening"`
		Error     int                   `json:"error"`
		Items     []overviewForwardItem `json:"items"`
	} `json:"forward,omitempty"`
}

type overviewDDNSItem struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Provider   string    `json:"provider"`
	Domains    []string  `json:"domains"`
	Phase      string    `json:"phase"`
	IPv4       string    `json:"ipv4,omitempty"`
	IPv6       string    `json:"ipv6,omitempty"`
	LastResult string    `json:"last_result,omitempty"`
	Error      string    `json:"error,omitempty"`
	CheckedAt  time.Time `json:"checked_at,omitzero"`
}

type overviewACMEItem struct {
	ID        string    `json:"id"`
	Domains   []string  `json:"domains"`
	Challenge string    `json:"challenge"`
	State     string    `json:"state"`
	NotAfter  time.Time `json:"not_after,omitzero"`
	Error     string    `json:"error,omitempty"`
}

type overviewListener struct {
	Name  string `json:"name"`
	Addr  string `json:"addr"`
	State string `json:"state"`
	Error string `json:"error,omitempty"`
}

// buildOverview 汇总各功能的当前状态。关闭的功能只返回 {"enabled":false}，不触碰其管理器。
func (a *webApp) buildOverview(now time.Time) map[string]any {
	out := map[string]any{
		"csrf":     a.csrf,
		"system":   a.overviewSystem(now),
		"features": a.overviewFeatures(),
	}

	rulesBlock := overviewRules{}
	if m := a.rulesM(); m != nil {
		rulesBlock.Enabled = true
		summarizeRules(&rulesBlock, m.List())
	}
	out["rules"] = rulesBlock

	ddnsBlock := map[string]any{"enabled": false}
	if m := a.ddnsM(); m != nil {
		ddnsBlock = summarizeDDNS(m.List())
	}
	out["ddns"] = ddnsBlock

	proxyBlock := map[string]any{"enabled": false}
	if m := a.proxyM(); m != nil {
		sites := m.List()
		enabled, requests, errs := 0, uint64(0), uint64(0)
		for _, s := range sites {
			if s.Site.Enabled {
				enabled++
			}
			requests += s.Status.Requests
			errs += s.Status.Errors
		}
		listeners := []overviewListener{}
		for _, l := range m.Status().Listeners {
			listeners = append(listeners, overviewListener{Name: l.Name, Addr: l.Addr, State: l.State, Error: l.Error})
		}
		proxyBlock = map[string]any{"enabled": true, "listeners": listeners, "sites": len(sites),
			"enabled_sites": enabled, "requests": requests, "errors": errs}
	}
	out["proxy"] = proxyBlock

	acmeBlock := map[string]any{"enabled": false}
	if m := a.acmeM(); m != nil {
		items, valid, failed, soon := []overviewACMEItem{}, 0, 0, 0
		for _, v := range m.List() {
			items = append(items, overviewACMEItem{ID: v.Cert.ID, Domains: v.Cert.Domains, Challenge: v.Cert.Challenge,
				State: v.Status.State, NotAfter: v.Status.NotAfter, Error: v.Status.LastError})
			switch v.Status.State {
			case "valid":
				valid++
				if !v.Status.NotAfter.IsZero() && v.Status.NotAfter.Sub(now) <= acmeExpiringSoon {
					soon++
				}
			case "error":
				failed++
			}
		}
		acmeBlock = map[string]any{"enabled": true, "total": len(items), "valid": valid, "error": failed,
			"expiring_soon": soon, "items": items}
	}
	out["acme"] = acmeBlock
	return out
}

func summarizeRules(block *overviewRules, views []rules.View) {
	stun := &struct {
		Total   int                `json:"total"`
		Enabled int                `json:"enabled"`
		Public  int                `json:"public"`
		Observe int                `json:"observed"`
		Error   int                `json:"error"`
		Items   []overviewStunItem `json:"items"`
	}{Items: []overviewStunItem{}}
	forward := &struct {
		Total     int                   `json:"total"`
		Enabled   int                   `json:"enabled"`
		Listening int                   `json:"listening"`
		Error     int                   `json:"error"`
		Items     []overviewForwardItem `json:"items"`
	}{Items: []overviewForwardItem{}}
	for _, v := range views {
		r, s := v.Rule, v.Status
		switch r.Mode {
		case "forward":
			forward.Total++
			if r.Enabled {
				forward.Enabled++
				switch s.Phase {
				case "reachable":
					forward.Listening++
				case "error":
					forward.Error++
				}
			}
			forward.Items = append(forward.Items, overviewForwardItem{ID: r.ID, Name: r.Name, Protocol: r.Protocol,
				Enabled: r.Enabled, Phase: phaseOf(r.Enabled, s.Phase), Listen: r.Listen, Target: r.Target, Error: s.Error})
		default:
			stun.Total++
			if r.Enabled {
				stun.Enabled++
				switch s.Phase {
				case "reachable":
					stun.Public++
				case "observed":
					stun.Observe++
				case "error":
					stun.Error++
				}
			}
			stun.Items = append(stun.Items, overviewStunItem{ID: r.ID, Name: r.Name, Protocol: r.Protocol, Enabled: r.Enabled,
				Phase: phaseOf(r.Enabled, s.Phase), Mapped: s.Mapped, Verification: s.Verification, Error: s.Error, UpdatedAt: s.UpdatedAt})
		}
	}
	block.STUN, block.Forward = stun, forward
}

func phaseOf(enabled bool, phase string) string {
	if !enabled {
		return "disabled"
	}
	if phase == "" {
		return "starting"
	}
	return phase
}

func summarizeDDNS(views []ddns.View) map[string]any {
	items, enabled, ok, failed := []overviewDDNSItem{}, 0, 0, 0
	for _, v := range views {
		if v.Task.Enabled {
			enabled++
			switch v.Status.Phase {
			case "ok":
				ok++
			case "error":
				failed++
			}
		}
		items = append(items, overviewDDNSItem{ID: v.Task.ID, Name: v.Task.Name, Provider: v.Task.Provider,
			Domains: v.Task.Domains, Phase: v.Status.Phase, IPv4: v.Status.IPv4, IPv6: v.Status.IPv6,
			LastResult: v.Status.LastResult, Error: v.Status.Error, CheckedAt: v.Status.CheckedAt})
	}
	return map[string]any{"enabled": true, "total": len(views), "enabled_tasks": enabled, "ok": ok, "error": failed, "items": items}
}

func (a *webApp) overviewFeatures() []featureInfo {
	if a.features == nil {
		return []featureInfo{}
	}
	return a.features.List()
}

func (a *webApp) overviewSystem(now time.Time) overviewSystem {
	started := a.started
	if started.IsZero() {
		started = now
	}
	tlsMode := a.tlsMode
	if tlsMode == "" {
		tlsMode = "none"
	}
	return overviewSystem{Listen: a.listenHost(), TLS: tlsMode, UptimeSeconds: int64(now.Sub(started).Seconds()),
		Version: buildVersion(), Time: now}
}

// version 由发布构建通过 -ldflags "-X main.version=v1.2.3" 注入；为空时退回到版本控制信息。
var version string

// buildVersion 返回发布版本号；没有时返回版本控制信息（短提交号），都没有则为 dev。
func buildVersion() string {
	if version != "" {
		return version
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "dev"
	}
	rev, dirty := "", false
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	if rev == "" {
		return "dev"
	}
	rev = rev[:min(len(rev), 7)]
	if dirty {
		rev += "-dirty"
	}
	return strings.TrimSpace(rev)
}

func (a *webApp) overviewRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/overview", func(w http.ResponseWriter, _ *http.Request) {
		writeRuleJSON(w, http.StatusOK, a.buildOverview(time.Now()))
	})
}
