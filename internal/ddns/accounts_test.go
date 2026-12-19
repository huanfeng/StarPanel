package ddns

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestLegacyTokensMigrateToAccounts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ddns.json")
	legacy := `{"version":1,"tasks":[
	 {"id":"aaaaaaaaaaaaaaaaaaaaaaaa","name":"a","enabled":false,"provider":"cloudflare","ip_version":"ipv4","domains":["a.example.com"],"interval_seconds":300,"source":{"type":"http"},"cloudflare":{"api_token":"token-one","ttl":1},"webhook":{}},
	 {"id":"bbbbbbbbbbbbbbbbbbbbbbbb","name":"b","enabled":false,"provider":"cloudflare","ip_version":"ipv4","domains":["b.example.com"],"interval_seconds":300,"source":{"type":"http"},"cloudflare":{"api_token":"token-one","ttl":1},"webhook":{}},
	 {"id":"cccccccccccccccccccccccc","name":"c","enabled":false,"provider":"cloudflare","ip_version":"ipv4","domains":["c.example.com"],"interval_seconds":300,"source":{"type":"http"},"cloudflare":{"api_token":"token-two","ttl":1},"webhook":{}},
	 {"id":"dddddddddddddddddddddddd","name":"d","enabled":false,"provider":"webhook","ip_version":"ipv4","domains":["d.example.com"],"interval_seconds":300,"source":{"type":"http"},"cloudflare":{},"webhook":{"url":"https://hook.example.com/?ip=#{ip}","method":"GET"}}
	]}`
	if err := os.WriteFile(path, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	m, err := Open(t.Context(), Options{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	accounts := m.Accounts()
	if len(accounts) != 2 || accounts[0].Name != "Cloudflare" || accounts[0].Tasks != 2 || accounts[1].Name != "Cloudflare 2" || accounts[1].Tasks != 1 {
		t.Fatalf("accounts %+v", accounts)
	}
	list := m.List()
	if list[0].Task.Account != accounts[0].ID || list[1].Task.Account != accounts[0].ID ||
		list[2].Task.Account != accounts[1].ID || list[3].Task.Account != "" {
		t.Fatalf("tasks not linked: %+v", list)
	}
	m.Close()
	data, _ := os.ReadFile(path)
	text := string(data)
	if !strings.Contains(text, `"version": 2`) || strings.Count(text, "token-one") != 1 || strings.Count(text, "token-two") != 1 {
		t.Fatalf("file not rewritten as v2 with one copy of each token:\n%s", text)
	}
	// 再次打开读到的是 v2，结果一致。
	m2, err := Open(t.Context(), Options{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()
	if len(m2.Accounts()) != 2 {
		t.Fatal("v2 reload lost accounts")
	}
}

func TestAccountLifecycle(t *testing.T) {
	m, err := Open(t.Context(), Options{Path: filepath.Join(t.TempDir(), "ddns.json")})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	for name, bad := range map[string]Account{
		"空名称":       {Name: " ", Provider: "cloudflare", APIToken: ptr("x")},
		"未知类型":      {Name: "a", Provider: "dnspod", APIToken: ptr("x")},
		"无 Token":   {Name: "a", Provider: "cloudflare"},
		"Token 含空格": {Name: "a", Provider: "cloudflare", APIToken: ptr("a b")},
	} {
		if _, err := m.CreateAccount(bad); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	account, err := m.CreateAccount(Account{Name: " 主账号 ", Provider: "Cloudflare", APIToken: ptr(" secret-1 ")})
	if err != nil || account.Name != "主账号" || account.Provider != "cloudflare" || !account.APITokenSet {
		t.Fatalf("%+v %v", account, err)
	}
	// 留空 Token 保留原值。
	if _, err := m.UpdateAccount(account.ID, Account{Name: "改名", Provider: "cloudflare"}); err != nil {
		t.Fatal(err)
	}
	if m.accounts[0].token() != "secret-1" || m.accounts[0].Name != "改名" {
		t.Fatalf("%+v", m.accounts[0])
	}
	// 被任务引用时不能删除。
	task := cfTask()
	task.Enabled = false
	task.Account = account.ID
	view, err := m.Create(task)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.DeleteAccount(account.ID); err == nil || !strings.Contains(err.Error(), "1 个任务") {
		t.Fatalf("in-use account deleted: %v", err)
	}
	// 引用不存在的账号会被拒绝。
	task.Account = "ffffffffffffffffffffffff"
	if _, err := m.Create(task); err == nil {
		t.Fatal("unknown account accepted")
	}
	if err := m.Delete(view.Task.ID); err != nil {
		t.Fatal(err)
	}
	if err := m.DeleteAccount(account.ID); err != nil {
		t.Fatal(err)
	}
	if err := m.DeleteAccount(account.ID); err != ErrAccountNotFound {
		t.Fatalf("got %v", err)
	}
}

func TestAccountTokenChangeRestartsTasks(t *testing.T) {
	h := newHarness(t, nil)
	view, err := h.m.Create(h.cfTask())
	if err != nil {
		t.Fatal(err)
	}
	h.cycleDone()
	if v := h.view(view.Task.ID); v.Status.Phase != "ok" {
		t.Fatalf("%+v", v.Status)
	}
	// 换成错误的 Token：任务应立即用新凭据重启，并因鉴权失败报错。
	if _, err := h.m.UpdateAccount(h.account, Account{Name: "测试账号", Provider: "cloudflare", APIToken: ptr("wrong-token")}); err != nil {
		t.Fatal(err)
	}
	h.cycleDone()
	if v := h.view(view.Task.ID); v.Status.Phase != "error" || strings.Contains(v.Status.Error, "wrong-token") {
		t.Fatalf("task did not restart with new token or leaked it: %+v", v.Status)
	}
	if _, err := h.m.UpdateAccount(h.account, Account{Name: "测试账号", Provider: "cloudflare", APIToken: ptr(testToken)}); err != nil {
		t.Fatal(err)
	}
	h.cycleDone()
	if v := h.view(view.Task.ID); v.Status.Phase != "ok" {
		t.Fatalf("%+v", v.Status)
	}
}

func TestCheckAccountListsZones(t *testing.T) {
	h := newHarness(t, nil)
	check, err := h.m.CheckAccount(t.Context(), h.account)
	if err != nil || len(check.Zones) != 1 || check.Zones[0] != "example.com" {
		t.Fatalf("%+v %v", check, err)
	}
	bad, _ := h.m.CreateAccount(Account{Name: "坏的", Provider: "cloudflare", APIToken: ptr("wrong-token")})
	if _, err := h.m.CheckAccount(t.Context(), bad.ID); err == nil || strings.Contains(err.Error(), "wrong-token") {
		t.Fatalf("bad token: %v", err)
	}
	if _, err := h.m.CheckAccount(t.Context(), "missing"); err != ErrAccountNotFound {
		t.Fatalf("got %v", err)
	}
}

func TestFailingSourceWarnsOnceAndRecovers(t *testing.T) {
	h := newHarness(t, nil)
	var broken atomic.Bool
	broken.Store(true)
	flaky := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if broken.Load() {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte("203.0.113.1"))
	}))
	t.Cleanup(flaky.Close)
	task := h.cfTask()
	task.Source.HTTPURLs = []string{flaky.URL, h.ipURL}
	view, err := h.m.Create(task)
	if err != nil {
		t.Fatal(err)
	}
	h.cycleDone()
	h.fire()
	h.cycleDone()
	if v := h.view(view.Task.ID); v.Status.Phase != "ok" || v.Status.IPv4 != "203.0.113.1" {
		t.Fatalf("fallback source not used: %+v", v.Status)
	}
	warns, infos := sourceEvents(t, h, view.Task.ID)
	if warns != 1 || infos != 0 {
		t.Fatalf("want exactly one warning after two failing cycles, got %d warn %d info", warns, infos)
	}
	broken.Store(false)
	h.fire()
	h.cycleDone()
	if warns, infos = sourceEvents(t, h, view.Task.ID); warns != 1 || infos != 1 {
		t.Fatalf("recovery not logged once: %d warn %d info", warns, infos)
	}
}

func sourceEvents(t *testing.T, h *harness, id string) (warns, infos int) {
	t.Helper()
	events, err := h.m.Logs(id)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range events {
		if e.Kind != "source" {
			continue
		}
		if e.Level == "warn" {
			warns++
		} else {
			infos++
		}
	}
	return
}
