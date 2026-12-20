package acme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/lego"
	legolog "github.com/go-acme/lego/v4/log"
	"github.com/go-acme/lego/v4/providers/dns/cloudflare"
	"github.com/go-acme/lego/v4/registration"
)

const (
	dnsPropagationTimeout = 3 * time.Minute
	dnsPollingInterval    = 5 * time.Second
	cloudflareTTL         = 120 // lego cloudflare 要求的最小 TTL
	cloudflareHTTPTimeout = 30 * time.Second
	legoOrderTimeout      = 90 * time.Second
	userAgent             = "StarPanel-ACME"
)

var silenceLego sync.Once

// ObtainRequest 是传给 obtain 实现的签发请求。
type ObtainRequest struct {
	Domains      []string
	Challenge    string
	DirectoryURL string
	Email        string
	Settings     Settings // 含保密字段，仅内部使用
}

// Issued 是签发结果：PEM 证书链（叶子在前）与 PEM 私钥。
type Issued struct {
	CertPEM []byte
	KeyPEM  []byte
}

type account struct {
	Email        string                 `json:"email"`
	DirectoryURL string                 `json:"directory_url"`
	Registration *registration.Resource `json:"registration,omitempty"`
	KeyPEM       string                 `json:"key_pem"`
	key          crypto.PrivateKey
}

func (a *account) GetEmail() string                        { return a.Email }
func (a *account) GetRegistration() *registration.Resource { return a.Registration }
func (a *account) GetPrivateKey() crypto.PrivateKey        { return a.key }

func (m *Manager) accountPath() string { return filepath.Join(m.opts.Dir, "account.json") }

func (m *Manager) loadAccount() {
	data, err := os.ReadFile(m.accountPath())
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			m.log.add("warn", "account", "读取 ACME 账号失败，将重新注册: "+err.Error())
		}
		return
	}
	var a account
	if err := json.Unmarshal(data, &a); err != nil {
		m.log.add("warn", "account", "ACME 账号文件损坏，将重新注册")
		return
	}
	block, _ := pem.Decode([]byte(a.KeyPEM))
	if block == nil {
		m.log.add("warn", "account", "ACME 账号私钥无效，将重新注册")
		return
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil || a.Registration == nil {
		m.log.add("warn", "account", "ACME 账号私钥或注册信息无效，将重新注册")
		return
	}
	a.key = key
	m.acct = &a
}

func (m *Manager) saveAccount(a *account) error {
	data, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(m.accountPath(), data)
}

func (m *Manager) legoConfig(user registration.User, dirURL string) *lego.Config {
	cfg := lego.NewConfig(user)
	cfg.CADirURL = dirURL
	cfg.UserAgent = userAgent
	if m.opts.HTTPClient != nil {
		cfg.HTTPClient = m.opts.HTTPClient
	}
	cfg.Certificate.KeyType = certcrypto.EC256
	cfg.Certificate.Timeout = legoOrderTimeout
	return cfg
}

// legoClient 返回已注册账号的 lego 客户端；邮箱或 CA 变化时重新生成密钥并注册。
func (m *Manager) legoClient(req ObtainRequest) (*lego.Client, error) {
	a := m.acct
	reuse := a != nil && a.Email == req.Email && a.DirectoryURL == req.DirectoryURL
	if reuse {
		client, err := lego.NewClient(m.legoConfig(a, req.DirectoryURL))
		if err != nil {
			return nil, fmt.Errorf("连接 ACME 服务器失败: %w", err)
		}
		return client, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	na := &account{
		Email: req.Email, DirectoryURL: req.DirectoryURL, key: key,
		KeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
	}
	client, err := lego.NewClient(m.legoConfig(na, req.DirectoryURL))
	if err != nil {
		return nil, fmt.Errorf("连接 ACME 服务器失败: %w", err)
	}
	reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
	if err != nil {
		return nil, fmt.Errorf("注册 ACME 账号失败: %w", err)
	}
	na.Registration = reg
	if err := m.saveAccount(na); err != nil {
		return nil, fmt.Errorf("保存 ACME 账号失败: %w", err)
	}
	m.acct = na
	m.log.add("info", "account", fmt.Sprintf("已向 %s 注册 ACME 账号 (%s)", req.DirectoryURL, req.Email))
	return client, nil
}

func (m *Manager) cloudflareProvider(token string) (*cloudflare.DNSProvider, error) {
	// 显式构造配置，不使用 NewDefaultConfig / NewDNSProvider，避免读取环境变量。
	httpClient := &http.Client{Timeout: cloudflareHTTPTimeout}
	if m.opts.HTTPClient != nil {
		httpClient = m.opts.HTTPClient
	}
	return cloudflare.NewDNSProviderConfig(&cloudflare.Config{
		AuthToken: token, TTL: cloudflareTTL,
		PropagationTimeout: dnsPropagationTimeout, PollingInterval: dnsPollingInterval,
		HTTPClient: httpClient,
	})
}

// legoObtain 是默认的签发实现。只会被调度协程调用，因此账号状态无需额外加锁。
func (m *Manager) legoObtain(ctx context.Context, req ObtainRequest) (*Issued, error) {
	silenceLego.Do(func() { legolog.Logger = log.New(io.Discard, "", 0) })
	client, err := m.legoClient(req)
	if err != nil {
		return nil, err
	}
	switch req.Challenge {
	case ChallengeHTTP01:
		// 自实现 provider：不让 lego 监听 80 端口。
		if err := client.Challenge.SetHTTP01Provider(m.http01); err != nil {
			return nil, err
		}
	case ChallengeDNS01:
		if req.Settings.CloudflareToken == nil {
			return nil, errors.New("dns-01 需要先设置 Cloudflare API Token")
		}
		p, err := m.cloudflareProvider(*req.Settings.CloudflareToken)
		if err != nil {
			return nil, err
		}
		if err := client.Challenge.SetDNS01Provider(p); err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("未知的验证方式")
	}
	res, err := client.Certificate.Obtain(certificate.ObtainRequest{Domains: req.Domains, Bundle: true})
	if err != nil {
		return nil, err
	}
	return &Issued{CertPEM: res.Certificate, KeyPEM: res.PrivateKey}, nil
}
