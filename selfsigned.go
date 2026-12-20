package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	selfSignedValidity = 5 * 365 * 24 * time.Hour
	selfSignedRenewAt  = 30 * 24 * time.Hour
)

// ensureSelfSignedCert 为非回环的管理监听准备自签名证书，使普通用户无需自备证书即可使用 HTTPS。
// 证书和私钥保存在 dir 下（私钥 0600）并跨重启复用；缺失、损坏、将在 30 天内到期或
// 不再覆盖当前监听地址时才重新生成。返回证书路径、私钥路径和证书 SHA-256 指纹。
func ensureSelfSignedCert(dir string, listen netip.Addr, now time.Time) (certPath, keyPath, fingerprint string, err error) {
	certPath, keyPath = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if fp, ok := reusableCert(certPath, keyPath, listen, now); ok {
		return certPath, keyPath, fp, nil
	}
	if err = os.MkdirAll(dir, 0o700); err != nil {
		return "", "", "", fmt.Errorf("create TLS directory: %w", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return "", "", "", err
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "StarPanel", Organization: []string{"StarPanel (self-signed)"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(selfSignedValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	template.IPAddresses, template.DNSNames = certNames(listen)
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return "", "", "", err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", "", err
	}
	// 先写私钥再写证书：证书存在即意味着私钥已就绪。
	if err = writeAtomic(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return "", "", "", err
	}
	if err = writeAtomic(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return "", "", "", err
	}
	sum := sha256.Sum256(der)
	return certPath, keyPath, formatFingerprint(sum[:]), nil
}

// certNames 列出证书应覆盖的地址：监听地址、回环地址、本机主机名。
func certNames(listen netip.Addr) ([]net.IP, []string) {
	ips := []net.IP{net.IP(listen.AsSlice()), net.IPv4(127, 0, 0, 1), net.IPv6loopback}
	names := []string{"localhost"}
	if host, err := os.Hostname(); err == nil && host != "" && !strings.ContainsAny(host, " /\\") {
		names = append(names, host)
	}
	return ips, names
}

func reusableCert(certPath, keyPath string, listen netip.Addr, now time.Time) (string, bool) {
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil || len(pair.Certificate) == 0 {
		return "", false
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || now.Add(selfSignedRenewAt).After(leaf.NotAfter) || now.Before(leaf.NotBefore) {
		return "", false
	}
	if !slices.ContainsFunc(leaf.IPAddresses, func(ip net.IP) bool { return ip.Equal(net.IP(listen.AsSlice())) }) {
		return "", false
	}
	sum := sha256.Sum256(pair.Certificate[0])
	return formatFingerprint(sum[:]), true
}

func formatFingerprint(sum []byte) string {
	h := strings.ToUpper(hex.EncodeToString(sum))
	parts := make([]string, 0, len(h)/2)
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tls-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_ = tmp.Chmod(mode) // CreateTemp 默认 0600；Windows 不支持完整的 chmod 语义，失败可忽略
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
