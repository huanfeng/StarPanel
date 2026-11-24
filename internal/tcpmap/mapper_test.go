//go:build linux || windows

package tcpmap

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"easypanel/internal/stun"
)

func TestMapperKeepsOneTCPPortAndForwardsHTTPS(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	stunListener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stunDone := make(chan error, 1)
	go func() { stunDone <- stun.ServeTCP(ctx, stunListener) }()
	defer func() {
		cancel()
		if err := <-stunDone; err != nil {
			t.Error(err)
		}
	}()

	keeperSources := make(chan string, 32)
	keeper := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodHead {
			t.Error("keepalive sent a method other than HEAD")
		}
		select {
		case keeperSources <- request.RemoteAddr:
		default:
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer keeper.Close()
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.TLS != nil {
			t.Error("TLS should terminate in the forwarder")
		}
		_, _ = io.WriteString(w, "local web service "+request.URL.Path)
	}))
	defer backend.Close()

	certFixture := httptest.NewTLSServer(http.NotFoundHandler())
	cert := certFixture.TLS.Certificates[0]
	client := certFixture.Client()
	certFixture.Close()
	privateKey, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	for file, data := range map[string]*pem.Block{
		certFile: {Type: "CERTIFICATE", Bytes: cert.Certificate[0]},
		keyFile:  {Type: "PRIVATE KEY", Bytes: privateKey},
	} {
		if err := os.WriteFile(file, pem.EncodeToMemory(data), 0600); err != nil {
			t.Fatal(err)
		}
	}

	reports := make(chan Report, 8)
	mapper, err := Start(ctx, Config{
		Listen: "127.0.0.1:0", Target: backend.Listener.Addr().String(),
		Servers: []string{stunListener.Addr().String()}, Keepalive: keeper.URL, Interval: 150 * time.Millisecond,
		CertFile: certFile, KeyFile: keyFile,
	}, func(ctx context.Context, report Report) {
		select {
		case reports <- report:
		case <-ctx.Done():
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mapper.Close()

	local := mapper.Addr().String()
	for range 2 {
		select {
		case report := <-reports:
			if report.Error != "" || !report.Keepalive || report.Local != local || report.Mapped.String() != local {
				t.Fatalf("unexpected mapping report: %+v", report)
			}
		case <-ctx.Done():
			t.Fatal("mapping did not report")
		}
		select {
		case source := <-keeperSources:
			if source != local {
				t.Fatalf("keepalive used %s instead of %s", source, local)
			}
		case <-ctx.Done():
			t.Fatal("server did not receive keepalive")
		}
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+local+"/demo", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK || string(body) != "local web service /demo" {
		t.Fatalf("unexpected forwarded HTTPS response: %d %q (%v)", response.StatusCode, body, err)
	}
}
