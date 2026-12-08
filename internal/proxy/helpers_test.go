package proxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type testEnv struct {
	t    *testing.T
	m    *Manager
	path string
	opts Options
}

func newEnv(t *testing.T, mutate func(*Options)) *testEnv {
	t.Helper()
	path := filepath.Join(t.TempDir(), "proxy.json")
	opts := Options{
		Path:       path,
		LocalAddrs: func() []netip.Addr { return nil },
		Resolve:    func(string) []netip.Addr { return nil },
	}
	if mutate != nil {
		mutate(&opts)
	}
	m, err := Open(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	return &testEnv{t: t, m: m, path: path, opts: opts}
}

// front 返回直接调用代理处理器的测试服务器（RemoteAddr 为 127.0.0.1）。
func (e *testEnv) front() *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(e.m.serve))
	e.t.Cleanup(srv.Close)
	return srv
}

func (e *testEnv) addSite(upstream string, mutate func(*Site)) View {
	e.t.Helper()
	s := Site{Name: "site", Enabled: true, Hosts: []string{"app.example.com"}, Upstream: upstream}
	if mutate != nil {
		mutate(&s)
	}
	v, err := e.m.Create(s)
	if err != nil {
		e.t.Fatal(err)
	}
	return v
}

func get(t *testing.T, base, host, path string, mutate func(*http.Request)) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest("GET", base+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	if mutate != nil {
		mutate(req)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 64<<10)
	n, _ := resp.Body.Read(buf)
	return resp, string(buf[:n])
}

func genCert(t *testing.T, dir, name, cn string, dns ...string) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: cn}, DNSNames: dns,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	certFile, keyFile = filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

// peerCN 用指定 SNI 握手并返回服务器证书的 CommonName。
func peerCN(t *testing.T, addr, sni string) (string, error) {
	t.Helper()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", addr,
		&tls.Config{ServerName: sni, InsecureSkipVerify: true})
	if err != nil {
		return "", err
	}
	defer conn.Close()
	return conn.ConnectionState().PeerCertificates[0].Subject.CommonName, nil
}

func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return port
}

func listenerAddr(t *testing.T, m *Manager, name string) string {
	t.Helper()
	for _, l := range m.Status().Listeners {
		if l.Name == name && l.State == "listening" {
			return l.Addr
		}
	}
	t.Fatalf("no listening %s listener: %+v", name, m.Status())
	return ""
}
