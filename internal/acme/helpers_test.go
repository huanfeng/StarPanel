package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *fakeClock { return &fakeClock{t: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type testCA struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
	der  []byte
	next int64
}

func newTestCA(t testing.TB) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(10 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &testCA{key: key, cert: cert, der: der, next: 100}
}

// issue 为指定公钥签发叶子证书，有效期 [from, from+life]。
func (ca *testCA) issue(t testing.TB, pub any, names []string, from time.Time, life time.Duration) []byte {
	t.Helper()
	ca.next++
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(ca.next), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: from, NotAfter: from.Add(life), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, pub, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.der})...)
}

func (ca *testCA) obtain(t testing.TB, names []string, from time.Time, life time.Duration) *Issued {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	return &Issued{
		CertPEM: ca.issue(t, &key.PublicKey, names, from, life),
		KeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	}
}

type env struct {
	t     *testing.T
	fake  *fakeObtain
	m     *Manager
	clock *fakeClock
	dir   string
	conf  string
	opts  Options
}

// newEnv 创建不会自动按时钟唤醒的 Manager（After 永不触发），测试用 kick 驱动。
func newEnv(t *testing.T, mutate func(*Options)) *env {
	t.Helper()
	dir := t.TempDir()
	e := &env{t: t, clock: newClock(), dir: filepath.Join(dir, "acme"), conf: filepath.Join(dir, "acme.json")}
	e.fake = newFakeObtain(t, e.clock)
	e.opts = Options{
		Dir: e.dir, ConfigPath: e.conf, Now: e.clock.Now, AllowInsecureDirectory: true,
		After:  func(time.Duration) <-chan time.Time { return nil },
		Obtain: e.fake.obtain,
	}
	if mutate != nil {
		mutate(&e.opts)
	}
	e.open()
	return e
}

func (e *env) open() {
	e.t.Helper()
	m, err := Open(context.Background(), e.opts)
	if err != nil {
		e.t.Fatal(err)
	}
	e.m = m
	e.t.Cleanup(m.Close)
}

func (e *env) reopen() {
	e.m.Close()
	e.open()
}

func (e *env) enable(token string) {
	e.t.Helper()
	s := Settings{Enabled: true, Email: "admin@example.com", AcceptTOS: true}
	if token != "" {
		s.CloudflareToken = &token
	}
	if _, err := e.m.SetSettings(s); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) create(domains []string, challenge string) View {
	e.t.Helper()
	v, err := e.m.Create(Certificate{Domains: domains, Challenge: challenge, Enabled: true})
	if err != nil {
		e.t.Fatal(err)
	}
	return v
}

func (e *env) status(id string) CertStatus {
	for _, v := range e.m.List() {
		if v.Cert.ID == id {
			return v.Status
		}
	}
	e.t.Fatalf("no cert %s", id)
	return CertStatus{}
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

// fakeObtain 记录调用并用测试 CA 按（假）时钟签发证书。
type fakeObtain struct {
	t     *testing.T
	ca    *testCA
	clock *fakeClock
	calls atomic.Int32
	life  time.Duration

	mu   sync.Mutex
	err  error
	hook func(ObtainRequest)
}

func newFakeObtain(t *testing.T, clock *fakeClock) *fakeObtain {
	return &fakeObtain{t: t, ca: newTestCA(t), clock: clock, life: 90 * 24 * time.Hour}
}

func (f *fakeObtain) setErr(err error) {
	f.mu.Lock()
	f.err = err
	f.mu.Unlock()
}

func (f *fakeObtain) setHook(h func(ObtainRequest)) {
	f.mu.Lock()
	f.hook = h
	f.mu.Unlock()
}

func (f *fakeObtain) obtain(_ context.Context, req ObtainRequest) (*Issued, error) {
	f.calls.Add(1)
	f.mu.Lock()
	err, hook := f.err, f.hook
	f.mu.Unlock()
	if hook != nil {
		hook(req)
	}
	if err != nil {
		return nil, err
	}
	return f.ca.obtain(f.t, req.Domains, f.clock.Now().Add(-time.Minute), f.life), nil
}
