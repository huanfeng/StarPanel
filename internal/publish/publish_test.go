package publish

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestWebhookPOSTKeepsDNSTargetAndRedirectTogether(t *testing.T) {
	var redirected atomic.Bool
	wanted := httpsUpdate(Target{Hostname: "device.example.com", Port: 8443}, netip.MustParseAddr("8.8.8.8"), time.Now().UTC())
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/destination", http.StatusTemporaryRedirect)
		case "/destination":
			redirected.Store(true)
		default:
			if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "Bearer test-token" {
				t.Error("incorrect webhook method or headers")
			}
			var got Update
			if err := json.NewDecoder(r.Body).Decode(&got); err != nil ||
				got.Port != wanted.Port || got.URL != wanted.URL || got.DNS == nil || *got.DNS != *wanted.DNS {
				t.Errorf("received webhook %+v (%v)", got, err)
			}
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer server.Close()
	ctx := context.Background()
	transport := server.Client().Transport
	if err := post(ctx, server.URL+"/webhook", "test-token", wanted, nil, transport); err != nil {
		t.Fatal(err)
	}
	if err := post(ctx, server.URL+"/redirect", "test-token", wanted, nil, transport); err == nil || redirected.Load() {
		t.Fatalf("followed a webhook redirect (%v)", err)
	}
}

func TestTCPMappingMustMatchIndependentlyVerifiedHTTPSAddress(t *testing.T) {
	const hostname = "device.example.com"
	const key = "a-test-secret-at-least-32-bytes-long"
	verified := netip.MustParseAddr("8.8.8.8")
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var target Target
		if err := json.NewDecoder(r.Body).Decode(&target); err != nil {
			t.Errorf("probe request: %v", err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(httpsUpdate(target, verified, time.Now().UTC()))
	}))
	defer server.Close()
	ctx := context.Background()
	for _, port := range []uint16{8443, 8444} {
		mapping := netip.AddrPortFrom(verified, port)
		update, err := verifyMapping(ctx, server.URL, key, hostname, mapping, server.Client().Transport)
		wantURL := "https://" + hostname + ":" + strconv.Itoa(int(port)) + "/"
		if err != nil || update.Address != verified.String() || update.Port != port || update.URL != wantURL {
			t.Fatalf("mapping %v: %+v, %v", mapping, update, err)
		}
	}
	mismatch := netip.MustParseAddrPort("1.1.1.1:8443")
	if update, err := verifyMapping(ctx, server.URL, key, hostname, mismatch, server.Client().Transport); err == nil || update.URL != "" {
		t.Fatalf("published a different address: %+v, %v", update, err)
	}
}

func TestUpdateSeparatesUDPFromBrowserRedirect(t *testing.T) {
	addr := netip.MustParseAddrPort("8.8.8.8:5000")
	now := time.Now()
	for _, update := range []Update{ObservedUDP(addr), VerifiedUDP(addr, now)} {
		if update.DNS != nil || update.URL != "" || update.Transport != "udp" || update.Port != 5000 {
			t.Fatalf("UDP update: %+v", update)
		}
	}
	hostname := "device.example.com"
	for _, tc := range []struct {
		addr, record, url string
		port              uint16
	}{
		{"8.8.8.8", "A", "https://device.example.com:8443/", 8443},
		{"2001:4860:4860::8888", "AAAA", "https://device.example.com/", 443},
	} {
		update := httpsUpdate(Target{Hostname: hostname, Port: tc.port}, netip.MustParseAddr(tc.addr), now)
		want := Record{Name: hostname, Type: tc.record, Value: tc.addr}
		if update.URL != tc.url || update.Port != tc.port || update.DNS == nil || *update.DNS != want {
			t.Errorf("HTTPS update: %+v", update)
		}
	}
}

func TestVerifierRejectsForwardedAddressAndInvalidTargets(t *testing.T) {
	const key = "a-test-secret-at-least-32-bytes-long"
	handler, err := Verifier(key, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		from, body, token string
		want              int
	}{
		{"8.8.8.8:45678", `{"hostname":"device.example.com","port":443}`, "invalid", http.StatusUnauthorized},
		{"127.0.0.1:45678", `{"hostname":"device.example.com","port":443}`, key, http.StatusBadRequest},
		{"100.64.0.1:45678", `{"hostname":"device.example.com","port":443}`, key, http.StatusBadRequest},
		{"8.8.8.8:45678", `{"hostname":"notexample.com","port":443}`, key, http.StatusBadRequest},
		{"8.8.8.8:45678", `{"hostname":"device.example.com","port":0}`, key, http.StatusBadRequest},
		{"8.8.8.8:45678", `{"hostname":"device.example.com","port":443,"address":"1.1.1.1"}`, key, http.StatusBadRequest},
	} {
		r := httptest.NewRequest(http.MethodPost, "/verify", strings.NewReader(tc.body))
		r.RemoteAddr = tc.from
		r.Header.Set("Authorization", "Bearer "+tc.token)
		r.Header.Set("X-Forwarded-For", "8.8.8.8")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("%s %s: got %d, want %d", tc.from, tc.body, w.Code, tc.want)
		}
	}
}

func TestHTTPSCheckRejectsUntrustedOrWrongNameCertificate(t *testing.T) {
	service := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer service.Close()
	endpoint := netip.MustParseAddrPort(service.Listener.Addr().String())
	if err := checkHTTPS(context.Background(), "https://untrusted.example.com/", endpoint); err == nil {
		t.Fatal("accepted an invalid TLS identity")
	}
}
