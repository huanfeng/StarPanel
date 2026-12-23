package mgmtweb

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"
)

func testCert(t *testing.T) *tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func reachable(port int) bool {
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableKeepAlives: true}}
	res, err := client.Get("https://127.0.0.1:" + strconv.Itoa(port) + "/")
	if err != nil {
		return false
	}
	res.Body.Close()
	return true
}

func TestMovePort(t *testing.T) {
	s := New("127.0.0.1", testCert(t), http.NotFoundHandler())
	port := freePort(t)
	if err := s.Start(port); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Wait(ctx) }()
	defer func() { cancel(); <-done }()

	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	if err := s.Apply(busy.Addr().(*net.TCPAddr).Port); err == nil {
		t.Fatal("busy port accepted")
	}
	if s.Port() != port || !reachable(port) {
		t.Fatal("old port must keep serving")
	}
	next := freePort(t)
	if err := s.Apply(next); err != nil {
		t.Fatal(err)
	}
	if s.Port() != next || !reachable(next) {
		t.Fatal("new port not serving")
	}
}

func TestPlainHTTPRedirectsOnSamePort(t *testing.T) {
	s := New("127.0.0.1", testCert(t), http.NotFoundHandler())
	port := freePort(t)
	if err := s.Start(port); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Wait(ctx) }()
	defer func() { cancel(); <-done }()

	address := "127.0.0.1:" + strconv.Itoa(port)
	// 一个迟迟不发数据的连接不能挡住其他访问
	idle, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	client := &http.Client{Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{DisableKeepAlives: true}}
	res, err := client.Get("http://" + address + "/a?b=1")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if want := "https://" + address + "/a?b=1"; res.StatusCode != http.StatusTemporaryRedirect || res.Header.Get("Location") != want {
		t.Fatalf("%d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if !reachable(port) {
		t.Fatal("https broken")
	}
}
