package main

import (
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"easypanel/internal/stun"
	"easypanel/internal/stunconfig"
)

func TestTCPDiagnosticUsesSavedSelectionAndShowsBothExitRegions(t *testing.T) {
	china := diagnosticTCPFixture(t, "223.5.5.5:45201")
	us := diagnosticTCPFixture(t, "8.8.8.8:45202")
	path := filepath.Join(t.TempDir(), "settings.json")
	store, err := stunconfig.Open(path, []string{china}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Set(stunconfig.Config{TCPManual: china + "\n" + us, TCPActive: &[]string{china}}); err != nil {
		t.Fatal(err)
	}
	app := &webApp{ctx: t.Context(), cfg: webConfig{network: "udp4"}, host: "127.0.0.1:8789", csrf: "diag-csrf", stunSettings: store}
	handler := app.routes()
	form := url.Values{"action": {"probe-config"}, "protocol": {"tcp"}, "source": {"custom"}, "server": {us, china}}
	send := func(csrf string) *httptest.ResponseRecorder {
		form.Set("csrf", csrf)
		req := httptest.NewRequest(http.MethodPost, "http://"+app.host+"/action", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	if w := send("wrong"); w.Code != http.StatusForbidden {
		t.Fatalf("CSRF guard returned %d", w.Code)
	}
	if w := send(app.csrf); w.Code != http.StatusSeeOther || w.Header().Get("Location") != diagnosticsPath {
		t.Fatalf("save and run returned %d %s", w.Code, w.Body)
	}
	app.jobs.Wait()
	report := app.state.TCPProbe
	if report == nil || len(report.Samples) != 2 || report.Mapping != "insufficient-data" ||
		report.Samples[0].Server != us || report.Samples[0].Region != "US" ||
		report.Samples[1].Server != china || report.Samples[1].Region != "CN" ||
		report.Samples[0].Local == "" || report.Samples[1].Local == "" {
		t.Fatalf("unexpected TCP diagnostic: %+v", report)
	}
	if got := store.Servers("tcp"); !slices.Equal(got, []string{china}) {
		t.Fatalf("diagnostic modified global rule selection: %v", got)
	}
	reopened, err := stunconfig.Open(path, []string{china}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if saved := reopened.Snapshot().TCPDiagnostic; saved == nil || !slices.Equal(*saved, []string{us, china}) {
		t.Fatalf("diagnostic selection was not saved: %v", saved)
	}
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, httptest.NewRequest(http.MethodGet, "http://"+app.host+diagnosticsPath, nil))
	for _, want := range []string{`data-region="US"`, `data-region="CN"`, "出口 IP 不一致", "IP Geolocation by DB-IP", "2 / 2 台服务器"} {
		if !strings.Contains(res.Body.String(), want) {
			t.Errorf("diagnostic page missing %s", want)
		}
	}
}

func diagnosticTCPFixture(t *testing.T, mapping string) string {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	endpoint := netip.MustParseAddrPort(mapping)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var msg [20]byte
		if _, err := io.ReadFull(conn, msg[:]); err != nil || binary.BigEndian.Uint16(msg[2:]) != 0 {
			return
		}
		if reply, ok := stun.BindingResponse(msg[:], endpoint); ok {
			_, _ = conn.Write(reply)
		}
	}()
	return listener.Addr().String()
}
