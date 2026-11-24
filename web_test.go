package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"easypanel/internal/publish"
	"easypanel/internal/stun"
	"easypanel/internal/tcpmap"
)

func TestWebAllowsOnlyLoopbackHostAndCSRFActions(t *testing.T) {
	app := &webApp{
		ctx: context.Background(), host: "127.0.0.1:8789", csrf: "test-csrf",
		cfg:   webConfig{rendezvous: "example.com:3478"},
		state: webStatus{Probe: &stun.Report{Mapping: "insufficient-data", Samples: []stun.Sample{{Server: "demo", Mapped: "8.8.8.8:7689"}}}},
	}
	handler := app.routes()
	send := func(method, host, path string, form url.Values) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://"+host+path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	if w := send(http.MethodGet, "example.com:8789", "/", nil); w.Code != http.StatusForbidden {
		t.Fatalf("foreign Host got %d", w.Code)
	}
	if w := send(http.MethodPost, app.host, "/action?csrf=test-csrf", url.Values{"action": {"code"}}); w.Code != http.StatusForbidden {
		t.Fatalf("query-only CSRF got %d", w.Code)
	}
	if w := send(http.MethodPost, app.host, "/action", url.Values{"action": {"code"}, "csrf": {app.csrf}}); w.Code != http.StatusSeeOther || app.code == "" {
		t.Fatalf("valid code request got %d", w.Code)
	}
	if w := send(http.MethodGet, app.host, diagnosticsPath, nil); w.Code != http.StatusOK ||
		!strings.Contains(w.Body.String(), app.code) || !strings.Contains(w.Body.String(), "8.8.8.8:7689") {
		t.Fatalf("unexpected home response: %d %s", w.Code, w.Body.String())
	}
	if w := send(http.MethodGet, app.host, "/api/status", nil); w.Code != http.StatusOK ||
		strings.Contains(w.Body.String(), app.code) || !strings.Contains(w.Body.String(), "8.8.8.8:7689") {
		t.Fatalf("unexpected status response: %d %s", w.Code, w.Body.String())
	}
}

func TestObservedEndpointRejectsAmbiguousMappings(t *testing.T) {
	report := stun.Report{Samples: []stun.Sample{{Mapped: "8.8.8.8:45000"}, {Mapped: "8.8.8.8:45001"}}}
	if _, ok := observedEndpoint(report); ok {
		t.Fatal("published an ambiguous mapping")
	}
	report.Samples[1].Mapped = report.Samples[0].Mapped
	if got, ok := observedEndpoint(report); !ok || got.String() != "8.8.8.8:45000" {
		t.Fatalf("same mapping: %v, %v", got, ok)
	}
	report.Samples = []stun.Sample{{Mapped: "100.64.12.34:45000"}}
	if _, ok := observedEndpoint(report); ok {
		t.Fatal("published a shared-space address")
	}
}

func TestManualProbeJoinsActiveProbeAndReportsPunchConflict(t *testing.T) {
	app := &webApp{host: "127.0.0.1:8789", csrf: "test-csrf"}
	handler := app.routes()
	post := func() *httptest.ResponseRecorder {
		form := url.Values{"action": {"probe"}, "csrf": {app.csrf}}
		r := httptest.NewRequest(http.MethodPost, "http://"+app.host+"/action", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://"+app.host+path, nil))
		return w
	}

	app.state.Busy = probeJob
	if w := post(); w.Code != http.StatusSeeOther || w.Header().Get("Location") != diagnosticsPath {
		t.Fatalf("active probe got %d %s", w.Code, w.Header().Get("Location"))
	}
	if body := get(diagnosticsPath).Body.String(); !strings.Contains(body, `src="/status.js"`) ||
		!strings.Contains(body, `data-busy="网络检测"`) || !strings.Contains(body, `data-job disabled`) {
		t.Fatal("active probe page is missing live status or an in-progress button")
	}
	if w := get("/status.js"); w.Code != http.StatusOK || w.Body.Len() == 0 {
		t.Fatalf("live status script unavailable: %d", w.Code)
	}

	app.state.Busy = punchJob
	if w := post(); w.Code != http.StatusSeeOther || w.Header().Get("Location") != diagnosticsPath+"?busy=1" {
		t.Fatalf("conflicting probe got %d %s", w.Code, w.Header().Get("Location"))
	}
	if body := get(diagnosticsPath + "?busy=1").Body.String(); !strings.Contains(body, "本次未启动") {
		t.Fatal("the conflict page did not explain the rejected action")
	}
}

func TestSTUNResultShowsSummaryForMixedResultsAndTotalLoss(t *testing.T) {
	app := &webApp{host: "127.0.0.1:8789"}
	handler := app.routes()
	for _, tc := range []struct {
		report stun.Report
		want   []string
	}{
		{
			report: stun.Report{Mapping: "same-across-tested-destinations", Samples: []stun.Sample{
				{Mapped: "8.8.8.8:7689"}, {Mapped: "8.8.8.8:7689"}, {Error: "binding response timed out"},
			}},
			want: []string{"2 / 3 台服务器", "已获得外部 UDP 映射", "8.8.8.8:7689", "多个目标看到同一映射", "binding response timed out"},
		},
		{
			report: stun.Report{Mapping: "insufficient-data", Samples: []stun.Sample{{Error: "binding response timed out"}}},
			want:   []string{"0 / 1 台服务器", "未获得外部 UDP 映射", "本次无法判断 UDP 打洞是否可行"},
		},
	} {
		app.state.Probe = &tc.report
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://"+app.host+diagnosticsPath, nil))
		for _, want := range tc.want {
			if !strings.Contains(w.Body.String(), want) {
				t.Errorf("expected %q in STUN result page", want)
			}
		}
	}
}

func TestTCPMappingClearsPublishedURLWhenNewEndpointCannotBeVerified(t *testing.T) {
	const event = "https_endpoint_verified"
	previous := publish.Update{Event: event, Address: "8.8.8.8", Port: 8443, URL: "https://device.example.com:8443/"}
	app := &webApp{
		cfg: webConfig{
			tcp: tcpmap.Config{Listen: "127.0.0.1:0"}, verifyURL: "https://verifier.example.com/verify",
			webhook: "https://updates.example.com/nat",
		},
		state: webStatus{HTTPS: &previous, TCPWebhook: "已发送"},
		sent:  map[string]publish.Update{event: previous},
	}
	report := tcpmap.Report{Mapped: netip.MustParseAddrPort("192.168.1.2:8444"), Keepalive: true}
	app.updateTCP(context.Background(), report)
	if app.state.TCP == nil || app.state.TCP.Mapped != report.Mapped {
		t.Fatal("TCP mapping should remain visible for diagnosis")
	}
	if app.state.HTTPS != nil || app.state.HTTPSError == "" || app.state.TCPWebhook != "" {
		t.Fatalf("unverified TCP mapping remained published: %+v", app.state)
	}
	if _, ok := app.sent[event]; ok {
		t.Fatal("old verification should not suppress the next successful publication")
	}
}
