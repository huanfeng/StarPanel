package acme

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeACME 是 RFC 8555 的最小子集实现，足以让真实 lego 客户端完成 http-01 签发。
// 它不校验 JWS 签名；验证挑战时直接调用 validate（测试里指向 Manager.HTTP01Handler）。
type fakeACME struct {
	t        *testing.T
	srv      *httptest.Server
	ca       *testCA
	validate func(domain, token string) (keyAuth string, ok bool)

	mu        sync.Mutex
	nonce     int
	accounts  int
	orders    map[string]*fakeOrder
	nextOrder int
	userAgent string
}

type fakeOrder struct {
	id         string
	domains    []string
	authzValid []bool
	status     string
	cert       []byte
}

func newFakeACME(t *testing.T) *fakeACME {
	f := &fakeACME{t: t, ca: newTestCA(t), orders: map[string]*fakeOrder{}}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeACME) url(format string, a ...any) string { return f.srv.URL + fmt.Sprintf(format, a...) }

func (f *fakeACME) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nonce++
	w.Header().Set("Replay-Nonce", fmt.Sprintf("nonce-%d", f.nonce))
	w.Header().Set("Cache-Control", "no-store")
	if ua := r.Header.Get("User-Agent"); ua != "" {
		f.userAgent = ua
	}
	path := r.URL.Path
	switch {
	case path == "/directory":
		f.json(w, 200, map[string]any{
			"newNonce": f.url("/nonce"), "newAccount": f.url("/new-acct"), "newOrder": f.url("/new-order"),
			"revokeCert": f.url("/revoke"), "keyChange": f.url("/key-change"),
			"meta": map[string]any{"termsOfService": f.url("/tos")},
		})
	case path == "/nonce":
		w.WriteHeader(http.StatusNoContent)
	case path == "/new-acct":
		f.accounts++
		w.Header().Set("Location", f.url("/acct/%d", f.accounts))
		f.json(w, 201, map[string]any{"status": "valid"})
	case path == "/new-order":
		var p struct {
			Identifiers []struct{ Type, Value string } `json:"identifiers"`
		}
		f.payload(r, &p)
		f.nextOrder++
		o := &fakeOrder{id: fmt.Sprint(f.nextOrder), status: "pending"}
		for _, id := range p.Identifiers {
			o.domains = append(o.domains, id.Value)
		}
		o.authzValid = make([]bool, len(o.domains))
		f.orders[o.id] = o
		w.Header().Set("Location", f.url("/order/%s", o.id))
		f.json(w, 201, f.orderJSON(o))
	case strings.HasPrefix(path, "/order/"):
		f.json(w, 200, f.orderJSON(f.orders[strings.TrimPrefix(path, "/order/")]))
	case strings.HasPrefix(path, "/authz/"):
		o, i := f.authz(path)
		f.json(w, 200, f.authzJSON(o, i))
	case strings.HasPrefix(path, "/chall/"):
		o, i := f.authz(path)
		token := fmt.Sprintf("token-%s-%d", o.id, i)
		keyAuth, ok := f.validate(o.domains[i], token)
		if ok && strings.HasPrefix(keyAuth, token+".") {
			o.authzValid[i] = true
		}
		f.json(w, 200, f.challengeJSON(o, i))
	case strings.HasPrefix(path, "/finalize/"):
		o := f.orders[strings.TrimPrefix(path, "/finalize/")]
		var p struct{ CSR string }
		f.payload(r, &p)
		der, err := base64.RawURLEncoding.DecodeString(p.CSR)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		o.cert = f.ca.issue(f.t, csr.PublicKey, csr.DNSNames, time.Now().Add(-time.Minute), 90*24*time.Hour)
		o.status = "valid"
		f.json(w, 200, f.orderJSON(o))
	case strings.HasPrefix(path, "/cert/"):
		o := f.orders[strings.TrimPrefix(path, "/cert/")]
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, _ = w.Write(o.cert)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeACME) authz(path string) (*fakeOrder, int) {
	parts := strings.Split(strings.Trim(path, "/"), "/") // authz/<order>/<i>
	var i int
	_, _ = fmt.Sscan(parts[2], &i)
	return f.orders[parts[1]], i
}

func (f *fakeACME) payload(r *http.Request, v any) {
	body, _ := io.ReadAll(r.Body)
	var jws struct{ Payload string }
	_ = json.Unmarshal(body, &jws)
	raw, _ := base64.RawURLEncoding.DecodeString(jws.Payload)
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, v)
	}
}

func (f *fakeACME) json(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeACME) orderJSON(o *fakeOrder) map[string]any {
	ids, authz := []map[string]string{}, []string{}
	allValid := true
	for i, d := range o.domains {
		ids = append(ids, map[string]string{"type": "dns", "value": d})
		authz = append(authz, f.url("/authz/%s/%d", o.id, i))
		allValid = allValid && o.authzValid[i]
	}
	status := o.status
	if status == "pending" && allValid {
		status = "ready"
	}
	m := map[string]any{"status": status, "identifiers": ids, "authorizations": authz, "finalize": f.url("/finalize/%s", o.id)}
	if o.status == "valid" {
		m["certificate"] = f.url("/cert/%s", o.id)
	}
	return m
}

func (f *fakeACME) challengeJSON(o *fakeOrder, i int) map[string]any {
	status := "pending"
	if o.authzValid[i] {
		status = "valid"
	}
	return map[string]any{"type": "http-01", "url": f.url("/chall/%s/%d", o.id, i), "token": fmt.Sprintf("token-%s-%d", o.id, i), "status": status}
}

func (f *fakeACME) authzJSON(o *fakeOrder, i int) map[string]any {
	status := "pending"
	if o.authzValid[i] {
		status = "valid"
	}
	return map[string]any{
		"status": status, "identifier": map[string]string{"type": "dns", "value": o.domains[i]},
		"challenges": []any{f.challengeJSON(o, i)},
	}
}

func (f *fakeACME) counts() (accounts, orders int, ua string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.accounts, len(f.orders), f.userAgent
}

// 真实 lego 客户端对本地假 ACME 服务器完成 http-01：注册账号、下单、挑战由
// Manager.HTTP01Handler 应答（不监听任何端口）、finalize、取回证书并通过 GetCertificate 提供。
func TestRealLegoHTTP01AgainstFakeACME(t *testing.T) {
	fa := newFakeACME(t)
	e := newEnv(t, func(o *Options) { o.Obtain = nil; o.HTTPClient = fa.srv.Client() })
	var cur atomic.Pointer[Manager]
	cur.Store(e.m)
	fa.validate = func(domain, token string) (string, bool) { return cur.Load().HTTP01Handler(domain, token) }
	settings := Settings{Enabled: true, Email: "admin@example.com", AcceptTOS: true, CA: "custom", DirectoryURL: fa.srv.URL + "/directory"}
	if _, err := e.m.SetSettings(settings); err != nil {
		t.Fatal(err)
	}
	v := e.create([]string{"web.example.com", "www.example.com"}, "http-01")
	eventually(t, "valid", func() bool {
		st := e.status(v.Cert.ID)
		if st.State == "error" {
			t.Fatalf("签发失败: %s", st.LastError)
		}
		return st.State == "valid"
	})
	st := e.status(v.Cert.ID)
	if st.Issuer != "Test CA" || !st.NotAfter.After(time.Now().Add(80*24*time.Hour)) {
		t.Fatalf("%+v", st)
	}
	c, err := e.m.GetCertificate(hello("www.example.com"))
	if err != nil || c == nil || c.Leaf == nil {
		t.Fatal(err)
	}
	if len(c.Leaf.DNSNames) != 2 {
		t.Fatalf("%v", c.Leaf.DNSNames)
	}
	// 挑战结束后 token 已被清理。
	if _, ok := e.m.HTTP01Handler("web.example.com", "token-1-0"); ok {
		t.Fatal("挑战结束后 token 应被清理")
	}
	accounts, orders, ua := fa.counts()
	if accounts != 1 || orders != 1 || !strings.Contains(ua, "EasyPanel") {
		t.Fatalf("accounts=%d orders=%d ua=%q", accounts, orders, ua)
	}
	if info, err := os.Stat(e.m.accountPath()); err != nil || info.Size() == 0 {
		t.Fatalf("账号文件: %v", err)
	}

	// 第二张证书复用账号。
	v2 := e.create([]string{"two.example.com"}, "http-01")
	eventually(t, "second valid", func() bool { return e.status(v2.Cert.ID).State == "valid" })
	if accounts, _, _ := fa.counts(); accounts != 1 {
		t.Fatalf("应复用账号，实际注册 %d 次", accounts)
	}
	// 重启后账号从磁盘恢复，仍不重复注册。
	e.reopen()
	cur.Store(e.m)
	v3 := e.create([]string{"three.example.com"}, "http-01")
	eventually(t, "third valid", func() bool { return e.status(v3.Cert.ID).State == "valid" })
	if accounts, _, _ := fa.counts(); accounts != 1 {
		t.Fatalf("重启后应复用账号，实际注册 %d 次", accounts)
	}
	// 邮箱变化后重新注册。
	settings.Email = "other@example.com"
	if _, err := e.m.SetSettings(settings); err != nil {
		t.Fatal(err)
	}
	v4 := e.create([]string{"four.example.com"}, "http-01")
	eventually(t, "fourth valid", func() bool { return e.status(v4.Cert.ID).State == "valid" })
	if accounts, _, _ := fa.counts(); accounts != 2 {
		t.Fatalf("邮箱变化应重新注册，实际 %d", accounts)
	}
}

// dns-01 在不联网时只能验证：配置显式传入 token、不读环境变量，且错误脱敏。
func TestCloudflareProviderUsesExplicitConfig(t *testing.T) {
	t.Setenv("CLOUDFLARE_DNS_API_TOKEN", "from-env")
	t.Setenv("CF_DNS_API_TOKEN", "from-env")
	e := newEnv(t, nil)
	p, err := e.m.cloudflareProvider("explicit-token")
	if err != nil {
		t.Fatal(err)
	}
	timeout, interval := p.Timeout()
	if timeout != dnsPropagationTimeout || interval != dnsPollingInterval {
		t.Fatalf("%v %v", timeout, interval)
	}
	if os.Getenv("CLOUDFLARE_DNS_API_TOKEN") != "from-env" {
		t.Fatal("不应修改环境变量")
	}
}
