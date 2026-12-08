package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestSelfSignedCertIsUsableAndReused(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tls")
	listen := netip.MustParseAddr("192.168.1.10")
	now := time.Now()
	certPath, keyPath, fp, err := ensureSelfSignedCert(dir, listen, now)
	if err != nil || fp == "" {
		t.Fatalf("generate: fp=%q err=%v", fp, err)
	}
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("cert/key must load as a TLS pair: %v", err)
	}
	leaf, _ := x509.ParseCertificate(pair.Certificate[0])
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	for _, name := range []string{"192.168.1.10", "127.0.0.1", "::1", "localhost"} {
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: name, CurrentTime: now}); err != nil {
			t.Errorf("certificate must cover %s: %v", name, err)
		}
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(keyPath); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("private key must be 0600: %v %v", info, err)
		}
	}
	_, _, again, err := ensureSelfSignedCert(dir, listen, now.Add(24*time.Hour))
	if err != nil || again != fp {
		t.Fatalf("a valid certificate must be reused across restarts: %q vs %q err=%v", again, fp, err)
	}
}

func TestSelfSignedCertRegeneratedWhenStale(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tls")
	listen := netip.MustParseAddr("192.168.1.10")
	now := time.Now()
	_, _, fp, err := ensureSelfSignedCert(dir, listen, now)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func() (netip.Addr, time.Time){
		"监听地址变化": func() (netip.Addr, time.Time) { return netip.MustParseAddr("10.0.0.2"), now },
		"临近到期":   func() (netip.Addr, time.Time) { return listen, now.Add(selfSignedValidity - 10*24*time.Hour) },
		"证书已经过期": func() (netip.Addr, time.Time) { return listen, now.Add(selfSignedValidity + time.Hour) },
	}
	for name, setup := range cases {
		addr, at := setup()
		_, _, next, err := ensureSelfSignedCert(dir, addr, at)
		if err != nil || next == fp {
			t.Errorf("%s: 应重新生成证书（err=%v）", name, err)
		}
		// 恢复到初始证书状态，保证各用例互不影响。
		if _, _, fp, err = ensureSelfSignedCert(dir, listen, now); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSelfSignedCertRecoversFromCorruptFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tls")
	listen := netip.MustParseAddr("192.168.1.10")
	certPath, _, _, err := ensureSelfSignedCert(dir, listen, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, []byte("garbage"), 0o644); err != nil {
		t.Fatal(err)
	}
	certPath, keyPath, _, err := ensureSelfSignedCert(dir, listen, time.Now())
	if err != nil {
		t.Fatalf("损坏的证书文件应被替换: %v", err)
	}
	data, _ := os.ReadFile(certPath)
	if block, _ := pem.Decode(data); block == nil {
		t.Fatal("重新生成后应是有效 PEM")
	}
	if _, err := tls.LoadX509KeyPair(certPath, keyPath); err != nil {
		t.Fatal(err)
	}
}
