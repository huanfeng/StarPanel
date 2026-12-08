package acme

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func hello(sni string) *tls.ClientHelloInfo { return &tls.ClientHelloInfo{ServerName: sni} }

func serialOf(t *testing.T, m *Manager, sni string) string {
	t.Helper()
	c, err := m.GetCertificate(hello(sni))
	if err != nil || c == nil {
		t.Fatalf("GetCertificate(%q) = %v, %v", sni, c, err)
	}
	return c.Leaf.SerialNumber.Text(16)
}

func TestSettingsValidationAndSecrets(t *testing.T) {
	e := newEnv(t, nil)
	tok := "cf-secret-token"
	if _, err := e.m.SetSettings(Settings{Enabled: true}); err == nil {
		t.Fatal("期望缺少邮箱时报错")
	}
	if _, err := e.m.SetSettings(Settings{Enabled: true, Email: "a@example.com"}); err == nil {
		t.Fatal("期望未同意条款时报错")
	}
	if _, err := e.m.SetSettings(Settings{Email: "not-an-email"}); err == nil {
		t.Fatal("期望邮箱无效时报错")
	}
	for _, s := range []Settings{
		{CA: "custom", DirectoryURL: ""},
		{RenewBeforeDays: 6}, {RenewBeforeDays: 61}, {CheckIntervalHours: 500}, {DNSProvider: "aliyun"}, {CA: "other"},
	} {
		if _, err := e.m.SetSettings(s); err == nil {
			t.Fatalf("期望报错: %+v", s)
		}
	}
	pub, err := e.m.SetSettings(Settings{Enabled: true, Email: "a@example.com", AcceptTOS: true, CloudflareToken: &tok})
	if err != nil {
		t.Fatal(err)
	}
	if !pub.CloudflareTokenSet || pub.RenewBeforeDays != 30 || pub.CheckIntervalHours != 12 || pub.CA != "letsencrypt" || pub.DNSProvider != "cloudflare" {
		t.Fatalf("%+v", pub)
	}
	data, _ := json.Marshal(e.m.Settings())
	if strings.Contains(string(data), tok) || !strings.Contains(string(data), `"cloudflare_token_set":true`) {
		t.Fatalf("公开设置泄露或缺少标记: %s", data)
	}
	// 不提交 token（nil）保留旧值；空字符串清除。
	if _, err := e.m.SetSettings(Settings{Enabled: true, Email: "b@example.com", AcceptTOS: true}); err != nil {
		t.Fatal(err)
	}
	if !e.m.Settings().CloudflareTokenSet {
		t.Fatal("token 应被保留")
	}
	empty := ""
	if pub, err := e.m.SetSettings(Settings{Email: "b@example.com", CloudflareToken: &empty}); err != nil || pub.CloudflareTokenSet {
		t.Fatalf("%+v %v", pub, err)
	}
	// 自定义 CA 默认必须 https。
	e2 := newEnv(t, func(o *Options) { o.AllowInsecureDirectory = false })
	if _, err := e2.m.SetSettings(Settings{CA: "custom", DirectoryURL: "http://ca.test/dir"}); err == nil {
		t.Fatal("期望 http 目录被拒绝")
	}
	if _, err := e2.m.SetSettings(Settings{CA: "custom", DirectoryURL: "https://ca.test/dir"}); err != nil {
		t.Fatal(err)
	}
}

func TestSecretsPersistedButNeverInViews(t *testing.T) {
	e := newEnv(t, nil)
	tok := "cf-secret-token"
	e.enable(tok)
	v := e.create([]string{"a.example.com"}, "dns-01")
	data, _ := json.Marshal(e.m.List())
	if strings.Contains(string(data), tok) {
		t.Fatal("视图泄露 token")
	}
	raw, err := os.ReadFile(e.conf)
	if err != nil || !strings.Contains(string(raw), tok) {
		t.Fatalf("token 应持久化: %v", err)
	}
	if os.PathSeparator == '/' {
		if info, _ := os.Stat(e.conf); info.Mode().Perm()&0077 != 0 {
			t.Fatalf("权限 %v", info.Mode())
		}
	}
	e.reopen()
	if !e.m.Settings().CloudflareTokenSet || len(e.m.List()) != 1 || e.m.List()[0].Cert.ID != v.Cert.ID {
		t.Fatal("重启后应恢复")
	}
}

func TestCertificateValidationAndConflicts(t *testing.T) {
	e := newEnv(t, nil)
	cases := []struct {
		name string
		c    Certificate
	}{
		{"空域名", Certificate{Challenge: "http-01"}},
		{"IP", Certificate{Domains: []string{"1.2.3.4"}}},
		{"无点", Certificate{Domains: []string{"localhost"}}},
		{"通配符 http-01", Certificate{Domains: []string{"*.example.com"}, Challenge: "http-01"}},
		{"通配符位置", Certificate{Domains: []string{"a.*.example.com"}, Challenge: "dns-01"}},
		{"重复", Certificate{Domains: []string{"a.example.com", "A.example.com."}}},
		{"未知验证", Certificate{Domains: []string{"a.example.com"}, Challenge: "tls-alpn-01"}},
		{"下划线", Certificate{Domains: []string{"a_b.example.com"}}},
	}
	for _, c := range cases {
		c.c.Enabled = true
		if _, err := e.m.Create(c.c); err == nil {
			t.Errorf("%s: 期望报错", c.name)
		}
	}
	many := make([]string, 17)
	for i := range many {
		many[i] = fmt.Sprintf("h%d.example.com", i)
	}
	if _, err := e.m.Create(Certificate{Domains: many}); err == nil {
		t.Error("超过 16 个域名应报错")
	}
	if _, err := e.m.Create(Certificate{Domains: []string{"a.example.com"}, Challenge: "dns-01", Enabled: true}); err == nil {
		t.Error("dns-01 无 token 应报错")
	}
	if _, err := e.m.Create(Certificate{Domains: []string{"*.example.com"}, Challenge: "dns-01"}); err != nil {
		t.Error(err)
	}
	tok := "t"
	if _, err := e.m.SetSettings(Settings{CloudflareToken: &tok}); err != nil {
		t.Fatal(err)
	}
	v, err := e.m.Create(Certificate{Domains: []string{"*.example.com", "example.com"}, Challenge: "dns-01", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.Create(Certificate{Domains: []string{"example.com"}, Enabled: true}); err == nil {
		t.Error("期望域名冲突")
	}
	other, err := e.m.Create(Certificate{Domains: []string{"example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.SetEnabled(other.Cert.ID, true); err == nil {
		t.Error("启用时应检测到冲突")
	}
	if _, err := e.m.SetEnabled(v.Cert.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.SetEnabled(other.Cert.ID, true); err != nil {
		t.Error(err)
	}
	// ACME 启用后，不能在仍有启用的 dns-01 证书时清除 token。
	e2 := newEnv(t, nil)
	e2.enable("tok")
	e2.create([]string{"a.example.com"}, "dns-01")
	empty := ""
	if _, err := e2.m.SetSettings(Settings{Enabled: true, Email: "admin@example.com", AcceptTOS: true, CloudflareToken: &empty}); err == nil {
		t.Error("清除 token 应被拒绝")
	}
}

func TestIssueServeSNIAndRestart(t *testing.T) {
	e := newEnv(t, nil)
	e.enable("tok")
	v := e.create([]string{"app.example.com", "*.wild.example.com"}, "dns-01")
	id := v.Cert.ID
	eventually(t, "valid", func() bool { return e.status(id).State == "valid" })
	st := e.status(id)
	if st.Serial == "" || st.Issuer != "Test CA" || st.NotAfter.IsZero() || st.NextRenew.Before(e.clock.Now()) || st.LastError != "" {
		t.Fatalf("%+v", st)
	}
	// 精确、单层通配、大小写与结尾点。
	want := serialOf(t, e.m, "app.example.com")
	if serialOf(t, e.m, "APP.example.com.") != want || serialOf(t, e.m, "x.wild.example.com") != want {
		t.Fatal("SNI 应命中同一证书")
	}
	for _, sni := range []string{"", "other.example.com", "wild.example.com", "a.b.wild.example.com", "example.com"} {
		if c, err := e.m.GetCertificate(hello(sni)); c != nil || err != nil {
			t.Fatalf("%q 应返回 (nil, nil): %v %v", sni, c, err)
		}
	}
	if _, err := os.Stat(e.m.pemPath(id)); err != nil {
		t.Fatal(err)
	}
	// 重启：从磁盘加载，不重新签发。
	calls := e.fake.calls.Load()
	e.reopen()
	if serialOf(t, e.m, "app.example.com") != want {
		t.Fatal("重启后应从磁盘加载")
	}
	time.Sleep(50 * time.Millisecond)
	if e.fake.calls.Load() != calls {
		t.Fatal("有效证书重启后不应重新签发")
	}
	// 禁用后不再提供；删除后清理 PEM。
	if _, err := e.m.SetEnabled(id, false); err != nil {
		t.Fatal(err)
	}
	if c, _ := e.m.GetCertificate(hello("app.example.com")); c != nil {
		t.Fatal("禁用的证书不应被提供")
	}
	if err := e.m.Delete(id); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(e.m.pemPath(id)); !os.IsNotExist(err) {
		t.Fatalf("PEM 应被删除: %v", err)
	}
	if err := e.m.Delete(id); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestRenewalReplacesCertificateAtomically(t *testing.T) {
	e := newEnv(t, nil)
	e.enable("")
	v := e.create([]string{"app.example.com"}, "http-01")
	id := v.Cert.ID
	eventually(t, "valid", func() bool { return e.status(id).State == "valid" })
	first := serialOf(t, e.m, "app.example.com")

	// 并发握手期间续期，-race 下验证热路径无数据竞争且始终拿到完整证书。
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				c, err := e.m.GetCertificate(hello("app.example.com"))
				if err != nil || c == nil || c.Leaf == nil || len(c.Certificate) == 0 {
					t.Error("握手期间证书缺失")
					return
				}
			}
		}()
	}
	// 还没到续期窗口：不应续期。
	e.clock.Advance(59 * 24 * time.Hour)
	e.m.kick()
	time.Sleep(50 * time.Millisecond)
	if e.fake.calls.Load() != 1 {
		t.Fatalf("未到续期时间却签发了: %d", e.fake.calls.Load())
	}
	e.clock.Advance(2 * 24 * time.Hour) // 距到期不足 30 天
	e.m.kick()
	eventually(t, "renewed", func() bool { return e.fake.calls.Load() == 2 && e.status(id).State == "valid" })
	eventually(t, "serial changed", func() bool { return serialOf(t, e.m, "app.example.com") != first })
	close(stop)
	wg.Wait()
	if st := e.status(id); st.NextRenew.Before(e.clock.Now().Add(20 * 24 * time.Hour)) {
		t.Fatalf("续期后下次续期时间应推后: %+v", st)
	}
}

func TestFailureBackoffAndRateLimitProtection(t *testing.T) {
	e := newEnv(t, nil)
	e.fake.setErr(errors.New("boom"))
	e.enable("")
	v := e.create([]string{"app.example.com"}, "http-01")
	id := v.Cert.ID
	eventually(t, "first failure", func() bool { return e.status(id).State == "error" })
	if e.fake.calls.Load() != 1 {
		t.Fatalf("calls=%d", e.fake.calls.Load())
	}
	st := e.status(id)
	if st.LastError != "boom" || st.NextRenew.Sub(e.clock.Now()) != 10*time.Minute {
		t.Fatalf("%+v", st)
	}
	// RunNow 不能绕过 10 分钟保护。
	if err := e.m.RunNow(id); err == nil || !strings.Contains(err.Error(), "10") {
		t.Fatalf("期望被拒绝: %v", err)
	}
	e.clock.Advance(9 * time.Minute)
	e.m.kick()
	time.Sleep(50 * time.Millisecond)
	if e.fake.calls.Load() != 1 {
		t.Fatal("10 分钟内不应重试")
	}
	if err := e.m.RunNow(id); err == nil {
		t.Fatal("9 分钟时 RunNow 仍应被拒绝")
	}
	// 失败状态跨重启保留：重启不会立刻重试。
	e.reopen()
	time.Sleep(50 * time.Millisecond)
	if e.fake.calls.Load() != 1 {
		t.Fatal("重启不应绕过重试保护")
	}
	e.clock.Advance(2 * time.Minute)
	e.m.kick()
	eventually(t, "second attempt", func() bool { return e.fake.calls.Load() == 2 })
	eventually(t, "second failure recorded", func() bool { return e.status(id).LastAttempt.Equal(e.clock.Now()) && e.status(id).State == "error" })
	// 恢复后成功，失败计数清零。
	e.fake.setErr(nil)
	e.clock.Advance(11 * time.Minute)
	e.m.kick()
	eventually(t, "valid", func() bool { return e.status(id).State == "valid" })
	if st := e.status(id); st.LastError != "" {
		t.Fatalf("%+v", st)
	}
}

func TestRetryDelay(t *testing.T) {
	want := []time.Duration{10 * time.Minute, 10 * time.Minute, 10 * time.Minute, 10 * time.Minute, 16 * time.Minute,
		32 * time.Minute, 64 * time.Minute, 128 * time.Minute, 256 * time.Minute, 6 * time.Hour, 6 * time.Hour}
	for i, w := range want {
		if got := retryDelay(i + 1); got != w {
			t.Errorf("fails=%d: %v, want %v", i+1, got, w)
		}
	}
	if retryDelay(1000) != 6*time.Hour {
		t.Error("上限应为 6 小时")
	}
}

func TestRunNowForcesRenewalAfterGap(t *testing.T) {
	e := newEnv(t, nil)
	if err := e.m.RunNow("nope"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	e.enable("")
	v := e.create([]string{"app.example.com"}, "http-01")
	id := v.Cert.ID
	eventually(t, "valid", func() bool { return e.status(id).State == "valid" })
	if err := e.m.RunNow(id); err != nil {
		t.Fatal(err)
	}
	eventually(t, "forced", func() bool { return e.fake.calls.Load() == 2 })
	if _, err := e.m.SetEnabled(id, false); err != nil {
		t.Fatal(err)
	}
	if err := e.m.RunNow(id); err == nil {
		t.Fatal("未启用的证书不应 RunNow")
	}
}

func TestIssuanceIsSerialized(t *testing.T) {
	e := newEnv(t, nil)
	var cur, max atomic.Int32
	e.fake.setHook(func(ObtainRequest) {
		n := cur.Add(1)
		for {
			m := max.Load()
			if n <= m || max.CompareAndSwap(m, n) {
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
		cur.Add(-1)
	})
	e.enable("")
	for i := range 4 {
		e.create([]string{fmt.Sprintf("h%d.example.com", i)}, "http-01")
	}
	eventually(t, "all valid", func() bool {
		for _, v := range e.m.List() {
			if v.Status.State != "valid" {
				return false
			}
		}
		return true
	})
	if max.Load() != 1 || e.fake.calls.Load() != 4 {
		t.Fatalf("max concurrent=%d calls=%d", max.Load(), e.fake.calls.Load())
	}
}

func TestErrorsAndLogsAreRedacted(t *testing.T) {
	e := newEnv(t, nil)
	tok := "super-secret-cf-token"
	e.fake.setErr(fmt.Errorf("cloudflare: request failed (Authorization: Bearer %s)", tok))
	e.enable(tok)
	v := e.create([]string{"app.example.com"}, "dns-01")
	eventually(t, "error", func() bool { return e.status(v.Cert.ID).State == "error" })
	st := e.status(v.Cert.ID)
	if strings.Contains(st.LastError, tok) || !strings.Contains(st.LastError, redactedSecret) {
		t.Fatalf("状态未脱敏: %q", st.LastError)
	}
	for _, ev := range e.m.Logs() {
		if strings.Contains(ev.Message, tok) {
			t.Fatalf("日志未脱敏: %+v", ev)
		}
	}
	raw, _ := json.Marshal(e.m.List())
	if strings.Contains(string(raw), tok) {
		t.Fatal("视图泄露")
	}
}

func TestDeleteWhileIssuingDiscardsResult(t *testing.T) {
	e := newEnv(t, nil)
	started, release := make(chan struct{}), make(chan struct{})
	e.fake.setHook(func(ObtainRequest) {
		close(started)
		<-release
	})
	e.enable("")
	v := e.create([]string{"app.example.com"}, "http-01")
	<-started
	if st := e.status(v.Cert.ID); st.State != "issuing" {
		t.Fatalf("%+v", st)
	}
	if err := e.m.RunNow(v.Cert.ID); err == nil {
		t.Fatal("签发中不应再 RunNow")
	}
	if err := e.m.Delete(v.Cert.ID); err != nil {
		t.Fatal(err)
	}
	close(release)
	time.Sleep(50 * time.Millisecond)
	if c, _ := e.m.GetCertificate(hello("app.example.com")); c != nil {
		t.Fatal("已删除证书的结果应被丢弃")
	}
	entries, _ := os.ReadDir(e.dir)
	for _, ent := range entries {
		if strings.HasSuffix(ent.Name(), ".pem") {
			t.Fatalf("不应残留 PEM: %s", ent.Name())
		}
	}
}

func TestEditDomainsReissuesAndStopsServingOldNames(t *testing.T) {
	e := newEnv(t, nil)
	e.enable("")
	v := e.create([]string{"a.example.com"}, "http-01")
	id := v.Cert.ID
	eventually(t, "valid", func() bool { return e.status(id).State == "valid" })
	if _, err := e.m.Update(id, Certificate{Domains: []string{"b.example.com"}, Challenge: "http-01", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if c, _ := e.m.GetCertificate(hello("a.example.com")); c != nil {
		t.Fatal("旧域名不应继续提供")
	}
	eventually(t, "reissued", func() bool { return e.fake.calls.Load() == 2 && e.status(id).State == "valid" })
	serialOf(t, e.m, "b.example.com")
}

func TestDisabledSettingsDoNotIssue(t *testing.T) {
	e := newEnv(t, nil)
	if _, err := e.m.Create(Certificate{Domains: []string{"a.example.com"}, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if e.fake.calls.Load() != 0 {
		t.Fatal("ACME 未启用时不应签发")
	}
	if err := e.m.RunNow(e.m.List()[0].Cert.ID); err == nil {
		t.Fatal("ACME 未启用时 RunNow 应报错")
	}
	e.enable("")
	eventually(t, "issued after enable", func() bool { return e.fake.calls.Load() == 1 })
}

func TestInvalidPEMOnDiskIsReissued(t *testing.T) {
	e := newEnv(t, nil)
	e.enable("")
	v := e.create([]string{"a.example.com"}, "http-01")
	eventually(t, "valid", func() bool { return e.status(v.Cert.ID).State == "valid" })
	e.m.Close()
	if err := os.WriteFile(e.m.pemPath(v.Cert.ID), []byte("garbage"), 0600); err != nil {
		t.Fatal(err)
	}
	e.open()
	eventually(t, "reissued", func() bool { return e.fake.calls.Load() == 2 && e.status(v.Cert.ID).State == "valid" })
}

func TestObtainResultMustMatchDomains(t *testing.T) {
	var ca *testCA
	e := newEnv(t, func(o *Options) {
		ca = newTestCA(t)
		o.Obtain = func(_ context.Context, req ObtainRequest) (*Issued, error) {
			return ca.obtain(t, []string{"evil.example.com"}, time.Now().Add(-time.Minute), 90*24*time.Hour), nil
		}
	})
	e.enable("")
	v := e.create([]string{"a.example.com"}, "http-01")
	eventually(t, "error", func() bool { return e.status(v.Cert.ID).State == "error" })
	if c, _ := e.m.GetCertificate(hello("evil.example.com")); c != nil {
		t.Fatal("不一致的证书不应被使用")
	}
	if _, err := os.Stat(e.m.pemPath(v.Cert.ID)); !os.IsNotExist(err) {
		t.Fatal("不应落盘")
	}
}

func TestHTTP01StoreExpiryAndHostMatch(t *testing.T) {
	clock := newClock()
	s := newHTTP01Store(clock.Now)
	if err := s.Present("App.Example.com", "tok", "tok.key"); err != nil {
		t.Fatal(err)
	}
	if v, ok := s.lookup("app.example.com", "tok"); !ok || v != "tok.key" {
		t.Fatal("应命中")
	}
	if _, ok := s.lookup("other.example.com", "tok"); ok {
		t.Fatal("Host 不匹配不应命中")
	}
	if _, ok := s.lookup("app.example.com", "nope"); ok {
		t.Fatal("token 不匹配不应命中")
	}
	clock.Advance(http01TTL - time.Second)
	if _, ok := s.lookup("app.example.com", "tok"); !ok {
		t.Fatal("未过期应命中")
	}
	clock.Advance(2 * time.Second)
	if _, ok := s.lookup("app.example.com", "tok"); ok {
		t.Fatal("过期后不应命中")
	}
	if len(s.m) != 0 {
		t.Fatal("过期项应被清理")
	}
	_ = s.Present("a.example.com", "t2", "k")
	_ = s.CleanUp("a.example.com", "t2", "k")
	if _, ok := s.lookup("a.example.com", "t2"); ok {
		t.Fatal("CleanUp 后不应命中")
	}
	for i := range maxHTTP01Entries {
		if err := s.Present("a.example.com", fmt.Sprint("x", i), "k"); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Present("a.example.com", "overflow", "k"); err == nil {
		t.Fatal("超过上限应拒绝")
	}
}
