package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestConnectCheckReportsTCPAndHTTPResults(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	open := listener.Addr().String()
	_ = listener.Close() // 关闭后同一端口用于验证「拒绝连接」
	refused, err := connectCheck(t.Context(), open)
	if err != nil || !strings.Contains(refused.(connectResult).Error, "拒绝") {
		t.Fatalf("closed port: %+v %v", refused, err)
	}
	server := httptest.NewServer(http.RedirectHandler("/next", http.StatusFound))
	defer server.Close()
	tcp, err := connectCheck(t.Context(), strings.TrimPrefix(server.URL, "http://"))
	if res := tcp.(connectResult); err != nil || res.Error != "" || res.Kind != "tcp" || res.Remote == "" {
		t.Fatalf("tcp: %+v %v", tcp, err)
	}
	web, err := connectCheck(t.Context(), server.URL+"/old")
	if res := web.(connectResult); err != nil || res.Kind != "http" || res.Status != http.StatusFound || res.Location != "/next" {
		t.Fatalf("http: %+v %v", web, err)
	}
	for _, bad := range []string{"", "example.com", "example.com:0", "ftp://example.com"} {
		if _, err := connectCheck(t.Context(), bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestTLSCheckShowsUntrustedCertificate(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	result, err := tlsCheck(t.Context(), server.URL)
	res := result.(tlsResult)
	if err != nil || res.Error != "" || res.Trusted || res.VerifyError == "" || len(res.Chain) == 0 || res.Version == "" {
		t.Fatalf("self-signed server: %+v %v", res, err)
	}
	if _, err := tlsCheck(t.Context(), "example.com:99999"); err == nil {
		t.Fatal("accepted an invalid port")
	}
}

func TestDNSCheckValidatesName(t *testing.T) {
	for _, bad := range []string{"", "192.168.1.10", "a b.example.com"} {
		if _, err := dnsCheck(t.Context(), bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestDiagnosticToolsRequireCSRF(t *testing.T) {
	app := &webApp{host: "127.0.0.1:8789", csrf: "tool-csrf"}
	handler := app.routes()
	if w := sendDiagnostic(handler, http.MethodPost, app.host, "/api/diagnostics/connect", ""); w.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF: %d", w.Code)
	}
	r := httptest.NewRequest(http.MethodPost, "http://"+app.host+"/api/diagnostics/connect", strings.NewReader(`{"target":"nope"}`))
	r.Header.Set("X-CSRF-Token", app.csrf)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "host:port") {
		t.Fatalf("invalid target: %d %s", w.Code, w.Body)
	}
}
