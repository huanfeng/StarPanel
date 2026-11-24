package main

import (
	"context"
	"net/http"
	"net/netip"
	"time"

	"easypanel/internal/ipregion"
	"easypanel/internal/stun"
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
			snapshot.TCPServers, snapshot.TCPFeed.Servers, snapshot.BuiltinTCPServers),
		build("udp", a.globalDiagnosticServers("udp"), snapshot.UDPDiagnostic,
			snapshot.UDPServers, snapshot.UDPFeed.Servers, snapshot.BuiltinUDPServers)
}

func (a *webApp) startDiagnostic(w http.ResponseWriter, r *http.Request) bool {
	action := r.PostForm.Get("action")
	protocol := "udp"
	switch action {
	case "probe-tcp":
		protocol = "tcp"
	case "probe-config":
		protocol = r.PostForm.Get("protocol")
		if (protocol != "udp" && protocol != "tcp") || a.stunSettings == nil {
			http.Error(w, "无效的诊断协议", http.StatusBadRequest)
			return false
		}
		var selected *[]string
		switch r.PostForm.Get("source") {
		case "inherit":
		case "custom":
			servers := append([]string{}, r.PostForm["server"]...)
			selected = &servers
		default:
			http.Error(w, "请选择诊断服务器来源", http.StatusBadRequest)
			return false
		}
		if err := a.stunSettings.SetDiagnostic(protocol, selected); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return false
		}
	}
	label, run := probeJob, a.probe
	if protocol == "tcp" {
		label, run = tcpProbeJob, a.probeTCP
	}
	if active := a.start(label, run); active != "" && (active != label || action == "probe-config") {
		http.Redirect(w, r, diagnosticsPath+"?busy=1", http.StatusSeeOther)
		return false
	}
	return true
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
