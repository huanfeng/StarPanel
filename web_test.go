package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"starpanel/internal/publish"
	"starpanel/internal/stun"
	"starpanel/internal/tcpmap"
)

func TestWebAllowsOnlyLoopbackHostAndCSRFActions(t *testing.T) {
	app := &webApp{
		ctx: context.Background(), host: "127.0.0.1:8789", csrf: "test-csrf",
		cfg:   webConfig{rendezvous: "example.com:3478"},
		state: webStatus{Probe: &stun.Report{Mapping: "insufficient-data", Samples: []stun.Sample{{Server: "demo", Mapped: "8.8.8.8:7689"}}}},
	}
	handler := app.routes()
	if w := sendDiagnostic(handler, http.MethodGet, "example.com:8789", "/", ""); w.Code != http.StatusForbidden {
		t.Fatalf("foreign Host got %d", w.Code)
	}
	if w := sendDiagnostic(handler, http.MethodPost, app.host, "/api/diagnostics/code?csrf=test-csrf", ""); w.Code != http.StatusForbidden {
		t.Fatalf("query-only CSRF got %d", w.Code)
	}
	if w := sendDiagnostic(handler, http.MethodPost, app.host, "/api/diagnostics/code", app.csrf); w.Code != http.StatusOK || app.code == "" {
		t.Fatalf("valid code request got %d", w.Code)
	}
	if w := sendDiagnostic(handler, http.MethodGet, app.host, "/api/diagnostics", ""); w.Code != http.StatusOK ||
		!strings.Contains(w.Body.String(), app.code) || !strings.Contains(w.Body.String(), "8.8.8.8:7689") {
		t.Fatalf("unexpected diagnostics response: %d %s", w.Code, w.Body.String())
	}
	if w := sendDiagnostic(handler, http.MethodGet, app.host, "/api/status", ""); w.Code != http.StatusOK ||
		strings.Contains(w.Body.String(), app.code) || !strings.Contains(w.Body.String(), "8.8.8.8:7689") {
		t.Fatalf("unexpected status response: %d %s", w.Code, w.Body.String())
	}
}

func sendDiagnostic(handler http.Handler, method, host, path, csrf string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://"+host+path, nil)
	if csrf != "" {
		r.Header.Set("X-CSRF-Token", csrf)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	return w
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
		return sendDiagnostic(handler, http.MethodPost, app.host, "/api/diagnostics/probe", app.csrf)
	}

	app.state.Busy = probeJob
	if w := post(); w.Code != http.StatusAccepted || !strings.Contains(w.Body.String(), probeJob) {
		t.Fatalf("active probe got %d %s", w.Code, w.Body)
	}
	if body := sendDiagnostic(handler, http.MethodGet, app.host, "/api/diagnostics", "").Body.String(); !strings.Contains(body, `"busy":"网络检测"`) {
		t.Fatalf("diagnostics state lacks the running job: %s", body)
	}

	app.state.Busy = punchJob
	if w := post(); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "本次未启动") {
		t.Fatalf("conflicting probe got %d %s", w.Code, w.Body)
	}
}

func TestSTUNResultShowsSummaryForMixedResultsAndTotalLoss(t *testing.T) {
	app := &webApp{host: "127.0.0.1:8789"}
	handler := app.routes()
	for _, tc := range []struct {
		report    stun.Report
		responded int
		want      []string
	}{
		{
			report: stun.Report{Mapping: "same-across-tested-destinations", Samples: []stun.Sample{
				{Mapped: "8.8.8.8:7689"}, {Mapped: "8.8.8.8:7689"}, {Error: "binding response timed out"},
			}},
			responded: 2,
			want:      []string{"8.8.8.8:7689", "多个目标看到同一映射", "binding response timed out"},
		},
		{
			report:    stun.Report{Mapping: "insufficient-data", Samples: []stun.Sample{{Error: "binding response timed out"}}},
			responded: 0,
			want:      []string{"本次无法判断 UDP 打洞是否可行"},
		},
	} {
		app.state.Probe = &tc.report
		w := sendDiagnostic(handler, http.MethodGet, app.host, "/api/diagnostics", "")
		var state struct {
			UDP struct {
				Responded int `json:"responded"`
			} `json:"udp"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &state); err != nil || state.UDP.Responded != tc.responded {
			t.Errorf("responded = %d, want %d (%v)", state.UDP.Responded, tc.responded, err)
		}
		for _, want := range tc.want {
			if !strings.Contains(w.Body.String(), want) {
				t.Errorf("expected %q in diagnostics state", want)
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
