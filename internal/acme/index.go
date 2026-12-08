package acme

import (
	"crypto/tls"
	"crypto/x509"
	"strings"
	"time"
)

// loadedCert 是已加载到内存的证书；加载后不可变，续期时整体替换。
type loadedCert struct {
	tls       *tls.Certificate
	notBefore time.Time
	notAfter  time.Time
	issuer    string
	serial    string
	names     []string // 证书实际包含的 DNS 名称（小写）
}

func parseLoaded(pem []byte) (*loadedCert, error) {
	pair, err := tls.X509KeyPair(pem, pem)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	pair.Leaf = leaf
	issuer := leaf.Issuer.CommonName
	if issuer == "" && len(leaf.Issuer.Organization) > 0 {
		issuer = leaf.Issuer.Organization[0]
	}
	names := make([]string, 0, len(leaf.DNSNames))
	for _, n := range leaf.DNSNames {
		names = append(names, strings.ToLower(n))
	}
	return &loadedCert{
		tls: &pair, notBefore: leaf.NotBefore, notAfter: leaf.NotAfter, issuer: issuer,
		serial: leaf.SerialNumber.Text(16), names: names,
	}, nil
}

func (l *loadedCert) covers(domains []string) bool {
	for _, d := range domains {
		found := false
		for _, n := range l.names {
			if n == d {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// certIndex 是按域名建立的只读索引，通过 atomic.Pointer 整体替换。
type certIndex struct {
	exact    map[string]*loadedCert
	wildcard map[string]*loadedCert // 键为 "example.com"，对应 "*.example.com"
}

func (ix *certIndex) lookup(host string) *tls.Certificate {
	if c := ix.exact[host]; c != nil {
		return c.tls
	}
	if _, rest, ok := strings.Cut(host, "."); ok {
		if c := ix.wildcard[rest]; c != nil {
			return c.tls
		}
	}
	return nil
}

func (ix *certIndex) add(domain string, c *loadedCert) {
	target := ix.exact
	if rest, ok := strings.CutPrefix(domain, "*."); ok {
		domain, target = rest, ix.wildcard
	}
	if old := target[domain]; old == nil || c.notAfter.After(old.notAfter) {
		target[domain] = c
	}
}

// GetCertificate 按 SNI 精确匹配、再单层通配匹配。无匹配返回 (nil, nil)，
// proxy 的 certStore 会据此回落到默认证书。热路径只读内存索引。
func (m *Manager) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	host := strings.ToLower(strings.TrimSuffix(hello.ServerName, "."))
	if host == "" {
		return nil, nil
	}
	ix := m.index.Load()
	if ix == nil {
		return nil, nil
	}
	return ix.lookup(host), nil
}
