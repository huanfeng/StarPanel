package proxy

import (
	"crypto/tls"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// CertProvider 是可插拔的证书来源（预留给 ACME 自动证书）。
// 返回 (nil, nil) 或错误表示该来源无法提供证书，继续尝试默认证书。
type CertProvider interface {
	GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error)
}

type fileKey struct{ cert, key string }

type fileStamp struct {
	certMod, keyMod   time.Time
	certSize, keySize int64
}

type loadedCert struct {
	cert  *tls.Certificate
	stamp fileStamp
}

// certStore 按 SNI 选择证书：站点证书文件 -> 证书提供者 -> 默认证书。
// 文件证书以 mtime+大小为准热加载；重载失败时继续使用上一份有效证书。
type certStore struct {
	provider  CertProvider
	siteFiles func(host string) (cert, key string)
	defaults  func() (cert, key string)
	log       *eventLog

	mu    sync.Mutex
	files map[fileKey]*loadedCert
}

func newCertStore(provider CertProvider, log *eventLog,
	siteFiles func(string) (string, string), defaults func() (string, string)) *certStore {
	return &certStore{provider: provider, log: log, siteFiles: siteFiles, defaults: defaults, files: make(map[fileKey]*loadedCert)}
}

// Reload 丢弃全部缓存，下次握手时重新读取证书文件。
func (s *certStore) Reload() {
	s.mu.Lock()
	clear(s.files)
	s.mu.Unlock()
}

func (s *certStore) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	host := strings.ToLower(strings.TrimSuffix(hello.ServerName, "."))
	if host != "" {
		if cf, kf := s.siteFiles(host); cf != "" {
			cert, err := s.load(cf, kf)
			if err == nil {
				return cert, nil
			}
			s.log.addLimited("cert-file:"+cf, "error", "cert", fmt.Sprintf("站点证书 %s 加载失败: %v", cf, err))
		}
		if s.provider != nil {
			cert, err := s.provider.GetCertificate(hello)
			if err == nil && cert != nil {
				return cert, nil
			}
			if err != nil {
				s.log.addLimited("provider", "error", "cert", fmt.Sprintf("证书提供者无法为 %s 提供证书: %v", safeText(host), err))
			}
		}
	}
	if cf, kf := s.defaults(); cf != "" {
		cert, err := s.load(cf, kf)
		if err == nil {
			return cert, nil
		}
		s.log.addLimited("cert-file:"+cf, "error", "cert", fmt.Sprintf("默认证书 %s 加载失败: %v", cf, err))
	}
	s.log.addLimited("nocert", "error", "cert", fmt.Sprintf("没有可用于 %q 的证书", safeText(host)))
	return nil, fmt.Errorf("no certificate for %q", host)
}

func stampOf(cert, key string) (fileStamp, error) {
	ci, err := os.Stat(cert)
	if err != nil {
		return fileStamp{}, err
	}
	ki, err := os.Stat(key)
	if err != nil {
		return fileStamp{}, err
	}
	return fileStamp{ci.ModTime(), ki.ModTime(), ci.Size(), ki.Size()}, nil
}

func (s *certStore) load(certFile, keyFile string) (*tls.Certificate, error) {
	k := fileKey{certFile, keyFile}
	stamp, statErr := stampOf(certFile, keyFile)
	s.mu.Lock()
	defer s.mu.Unlock()
	cached := s.files[k]
	if statErr == nil && cached != nil && cached.stamp == stamp {
		return cached.cert, nil
	}
	var cert tls.Certificate
	err := statErr
	if err == nil {
		cert, err = tls.LoadX509KeyPair(certFile, keyFile)
	}
	if err != nil {
		if cached != nil {
			s.log.addLimited("cert-stale:"+certFile, "warn", "cert", fmt.Sprintf("证书 %s 重新加载失败，继续使用旧证书: %v", certFile, err))
			return cached.cert, nil
		}
		return nil, err
	}
	s.files[k] = &loadedCert{cert: &cert, stamp: stamp}
	if cached != nil {
		s.log.add("info", "cert", "已重新加载证书 "+certFile)
	}
	return &cert, nil
}
