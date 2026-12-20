package main

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"time"

	"starpanel/internal/ipregion"
	"starpanel/internal/stun"
)

const diagnosticRegionVersion = ipregion.Version

type diagnosticServer struct {
	Address string
	Checked bool
}

type diagnosticChoices struct {
	Protocol string
	CSRF     string
	Busy     string
	Custom   bool
	Options  []diagnosticServer
	Count    int
}

func (a *webApp) globalDiagnosticServers(protocol string) []string {
	if protocol == "tcp" && a.cfg.tcpObservers != nil {
		return a.cfg.tcpObservers
	}
	if protocol == "udp" && (a.cfg.stunOverride || a.stunSettings == nil) {
		return a.cfg.stunServers
	}
	if a.stunSettings != nil {
		return a.stunSettings.Servers(protocol)
	}
	return nil
}

func (a *webApp) diagnosticServers(protocol string, global []string) []string {
	if a.stunSettings == nil {
		return global
	}
	snapshot := a.stunSettings.Snapshot()
	selected := snapshot.UDPDiagnostic
	if protocol == "tcp" {
		selected = snapshot.TCPDiagnostic
	}
	if selected != nil {
		return *selected
	}
	return global
}

func (a *webApp) diagnosticChoices() (tcp, udp diagnosticChoices) {
	if a.stunSettings == nil {
		return tcp, udp
	}
	snapshot := a.stunSettings.Snapshot()
	build := func(protocol string, global []string, custom *[]string, sources ...[]string) diagnosticChoices {
		selection := global
		if custom != nil {
			selection = *custom
		}
		view := diagnosticChoices{Protocol: protocol, CSRF: a.csrf, Custom: custom != nil, Count: len(selection)}
		checked := make(map[string]bool, len(selection))
		seen := make(map[string]bool)
		for _, address := range selection {
			checked[address] = true
		}
		for _, list := range append([][]string{selection, global}, sources...) {
			for _, address := range list {
				if !seen[address] {
					view.Options = append(view.Options, diagnosticServer{address, checked[address]})
					seen[address] = true
				}
			}
		}
		return view
	}
	return build("tcp", a.globalDiagnosticServers("tcp"), snapshot.TCPDiagnostic,
			snapshot.TCPServers, snapshot.BuiltinTCPServers),
		build("udp", a.globalDiagnosticServers("udp"), snapshot.UDPDiagnostic,
			snapshot.UDPServers, snapshot.BuiltinUDPServers)
}

func (a *webApp) startDiagnostic(w http.ResponseWriter, r *http.Request) bool {
	conflict, err := a.runDiagnostic(r.PostForm.Get("action"), r.PostForm.Get("protocol"), r.PostForm.Get("source"), r.PostForm["server"])
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return false
	}
	if conflict {
		http.Redirect(w, r, diagnosticsPath+"?busy=1", http.StatusSeeOther)
		return false
	}
	return true
}

// runDiagnostic 启动 UDP/TCP 网络检测；probe-config 先保存诊断服务器选择（source 为 inherit 或 custom）。
// 已有其它任务在运行时返回 conflict（同一项检测正在运行视为已启动）。
func (a *webApp) runDiagnostic(action, protocol, source string, servers []string) (conflict bool, err error) {
	switch action {
	case "probe":
		protocol = "udp"
	case "probe-tcp":
		protocol = "tcp"
	case "probe-config":
		if (protocol != "udp" && protocol != "tcp") || a.stunSettings == nil {
			return false, errors.New("无效的诊断协议")
		}
		var selected *[]string
		switch source {
		case "inherit":
		case "custom":
			list := append([]string{}, servers...)
			selected = &list
		default:
			return false, errors.New("请选择诊断服务器来源")
		}
		if err := a.stunSettings.SetDiagnostic(protocol, selected); err != nil {
			return false, err
		}
	default:
		return false, errors.New("未知的诊断操作")
	}
	label, run := probeJob, a.probe
	if protocol == "tcp" {
		label, run = tcpProbeJob, a.probeTCP
	}
	if active := a.start(label, run); active != "" && (active != label || action == "probe-config") {
		return true, nil
	}
	return false, nil
}

func (a *webApp) probeTCP() {
	ctx, cancel := context.WithTimeout(a.ctx, 18*time.Second)
	defer cancel()
	network := "tcp4"
	if a.cfg.network == "udp6" {
		network = "tcp6"
	}
	servers := a.diagnosticServers("tcp", a.globalDiagnosticServers("tcp"))
	report := stun.ProbeTCP(ctx, network, servers)
	addRegions(&report)
	a.mu.Lock()
	a.state.TCPProbe, a.state.TCPProbeAt = &report, time.Now().UTC()
	a.mu.Unlock()
}

func addRegions(report *stun.Report) {
	for i := range report.Samples {
		sample := &report.Samples[i]
		sample.Region = endpointRegion(sample.Mapped)
		sample.EndpointRegion = endpointRegion(sample.Endpoint)
	}
}

func endpointRegion(endpoint string) string {
	addr, err := netip.ParseAddrPort(endpoint)
	if err != nil {
		return ""
	}
	return ipregion.Lookup(addr.Addr())
}

func distinctObservedIPs(report *stun.Report) int {
	ips := make(map[netip.Addr]bool)
	for _, sample := range report.Samples {
		if endpoint, err := netip.ParseAddrPort(sample.Mapped); err == nil {
			ips[endpoint.Addr().Unmap()] = true
		}
	}
	return len(ips)
}
