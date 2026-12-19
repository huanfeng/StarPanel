package ddns

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func ptr[T any](v T) *T { return &v }

const testAccountID = "0123456789abcdef01234567"

func cfTask() Task {
	return Task{
		Name: "home", Enabled: true, Provider: "cloudflare", IPVersion: "ipv4",
		Domains: []string{"Home.Example.com."}, Source: Source{Type: "http"},
		Account: testAccountID,
	}
}

func hookTask() Task {
	return Task{
		Name: "hook", Enabled: true, Provider: "webhook", IPVersion: "ipv4",
		Domains: []string{"a.example.com"}, Source: Source{Type: "http"},
		Webhook: WebhookConfig{
			URL: "https://dns.example.com/update?d=#{domain}&ip=#{ip}", BearerToken: ptr("hook-bearer-secret"),
			Headers: &map[string]string{"X-Key": "header-secret-value"},
		},
	}
}

func TestNormalizeDefaultsAndDomains(t *testing.T) {
	task := cfTask()
	if err := task.normalize(nil, false); err != nil {
		t.Fatal(err)
	}
	if task.Domains[0] != "home.example.com" || task.Interval != 300 || task.Cloudflare.TTL != 1 {
		t.Fatalf("unexpected defaults: %+v", task)
	}
}

func TestNormalizeRejectsInvalid(t *testing.T) {
	cases := map[string]func(*Task){
		"空名称":       func(t *Task) { t.Name = " " },
		"未知服务商":     func(t *Task) { t.Provider = "x" },
		"未知版本":      func(t *Task) { t.IPVersion = "v5" },
		"间隔过小":      func(t *Task) { t.Interval = 5 },
		"间隔过大":      func(t *Task) { t.Interval = 86401 },
		"无域名":       func(t *Task) { t.Domains = nil },
		"IP 作域名":    func(t *Task) { t.Domains = []string{"1.2.3.4"} },
		"单标签域名":     func(t *Task) { t.Domains = []string{"localhost"} },
		"非法字符":      func(t *Task) { t.Domains = []string{"a b.example.com"} },
		"重复域名":      func(t *Task) { t.Domains = []string{"a.example.com", "A.example.com"} },
		"域名过多":      func(t *Task) { t.Domains = manyDomains(17) },
		"未选账号":      func(t *Task) { t.Account = "" },
		"Zone 无效":   func(t *Task) { t.Cloudflare.ZoneID = "xyz" },
		"TTL 无效":    func(t *Task) { t.Cloudflare.TTL = 30 },
		"来源未知":      func(t *Task) { t.Source.Type = "dns" },
		"来源 URL 无效": func(t *Task) { t.Source.HTTPURLs = []string{"ftp://x.example.com"} },
		"网卡为空":      func(t *Task) { t.Source = Source{Type: "interface"} },
		"规则为空":      func(t *Task) { t.Source = Source{Type: "rule"} },
		"规则来源 IPv6": func(t *Task) { t.Source = Source{Type: "rule", RuleID: "r"}; t.IPVersion = "ipv6" },
	}
	for name, mutate := range cases {
		task := cfTask()
		mutate(&task)
		if err := task.normalize(nil, false); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	// 通配符仅 Cloudflare 允许。
	task := hookTask()
	task.Domains = []string{"*.example.com"}
	if task.normalize(nil, false) == nil {
		t.Error("webhook should reject wildcard domain")
	}
	task = cfTask()
	task.Domains = []string{"*.example.com"}
	if err := task.normalize(nil, false); err != nil {
		t.Errorf("cloudflare wildcard: %v", err)
	}
}

func manyDomains(n int) []string {
	var list []string
	for i := range n {
		list = append(list, strings.Repeat("a", i+1)+".example.com")
	}
	return list
}

func TestNormalizeWebhookRequiresHTTPS(t *testing.T) {
	task := hookTask()
	task.Webhook.URL = "http://dns.example.com/update"
	if err := task.normalize(nil, false); err == nil {
		t.Fatal("http webhook accepted")
	}
	task = hookTask()
	task.Webhook.Method = "GET"
	task.Webhook.Body = "{}"
	if err := task.normalize(nil, false); err == nil {
		t.Fatal("GET with body accepted")
	}
	task = hookTask()
	task.Webhook.Method = ""
	if err := task.normalize(nil, false); err != nil || task.Webhook.Method != "GET" {
		t.Fatalf("default method: %v %q", err, task.Webhook.Method)
	}
	// 提供商之间的配置互不残留。
	if task.Account != "" || task.Cloudflare.TTL != 0 {
		t.Fatal("cloudflare config leaked into webhook task")
	}
}

func TestInterfaceSourceMustExist(t *testing.T) {
	ifaces := []NetInterface{{Name: "eth0"}}
	task := cfTask()
	task.Source = Source{Type: "interface", Interface: "eth9"}
	if err := task.normalize(ifaces, true); err == nil {
		t.Fatal("unknown interface accepted")
	}
	task.Source.Interface = "eth0"
	if err := task.normalize(ifaces, true); err != nil {
		t.Fatal(err)
	}
	// 加载时（checkInterface=false）不因网卡暂时缺失而失败。
	task.Source.Interface = "gone"
	if err := task.normalize(ifaces, false); err != nil {
		t.Fatal(err)
	}
}

func TestPreserveSecrets(t *testing.T) {
	oldHook := hookTask()
	_ = oldHook.normalize(nil, false)
	same := hookTask()
	same.Webhook.BearerToken, same.Webhook.Headers = nil, nil
	same.preserveSecrets(oldHook)
	if same.Webhook.BearerToken == nil || (*same.Webhook.Headers)["X-Key"] != "header-secret-value" {
		t.Fatal("webhook secrets not preserved for same URL")
	}
	other := hookTask()
	other.Webhook.URL = "https://other.example.com/"
	other.Webhook.BearerToken, other.Webhook.Headers = nil, nil
	other.preserveSecrets(oldHook)
	if other.Webhook.BearerToken != nil || other.Webhook.Headers != nil {
		t.Fatal("secrets must not follow a different URL")
	}
}

func TestPublicTaskHidesSecrets(t *testing.T) {
	for _, task := range []Task{cfTask(), hookTask()} {
		if err := task.normalize(nil, false); err != nil {
			t.Fatal(err)
		}
		data, _ := json.Marshal(task.public())
		for _, secret := range task.secrets() {
			if strings.Contains(string(data), secret) {
				t.Fatalf("public JSON leaks %q: %s", secret, data)
			}
		}
	}
	task := hookTask()
	_ = task.normalize(nil, false)
	p := task.public()
	if !p.Webhook.BearerTokenSet || len(p.Webhook.HeaderNames) != 1 || p.Webhook.HeaderNames[0] != "X-Key" {
		t.Fatalf("bad public webhook: %+v", p.Webhook)
	}
	cf := cfTask()
	_ = cf.normalize(nil, false)
	if cf.public().Account != testAccountID {
		t.Fatal("account missing from public task")
	}
}

func TestPersistenceRoundTripAndPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "ddns.json")
	m, err := Open(t.Context(), Options{Path: path, Interfaces: func() []NetInterface { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	disabled := hookTask()
	disabled.Enabled = false
	view, err := m.Create(disabled)
	if err != nil {
		t.Fatal(err)
	}
	account, err := m.CreateAccount(Account{Name: "主账号", Provider: "cloudflare", APIToken: ptr("cf-secret-token")})
	if err != nil {
		t.Fatal(err)
	}
	cf := cfTask()
	cf.Enabled = false
	cf.Account = account.ID
	cfView, err := m.Create(cf)
	if err != nil {
		t.Fatal(err)
	}
	m.Close()
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("mode %v err %v", info.Mode(), err)
		}
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "cf-secret-token") {
		t.Fatal("secret must be persisted so tasks keep working")
	}

	m2, err := Open(t.Context(), Options{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()
	list := m2.List()
	if len(list) != 2 || list[0].Task.ID != view.Task.ID || list[1].Task.ID != cfView.Task.ID {
		t.Fatalf("reload mismatch: %+v", list)
	}
	if list[0].Status.Phase != "disabled" || list[1].Task.Account != account.ID {
		t.Fatalf("unexpected reloaded state: %+v", list)
	}
	if accounts := m2.Accounts(); len(accounts) != 1 || accounts[0].Name != "主账号" || !accounts[0].APITokenSet || accounts[0].Tasks != 1 {
		t.Fatalf("accounts not reloaded: %+v", accounts)
	}
}

func TestOpenRejectsCorruptConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ddns.json")
	for _, body := range []string{
		`{"version":3,"tasks":[]}`,
		`{"version":2,"accounts":[],"tasks":[{"id":"0123456789abcdef01234567","name":"x","provider":"cloudflare","domains":["a.example.com"],"account":"ffffffffffffffffffffffff"}]}`,
		`{"version":1,"tasks":[{"id":"zz","name":"x"}]}`,
		`{"version":1,"tasks":[],"extra":1}`,
		`{"version":1,"tasks":[]} {}`,
	} {
		_ = os.WriteFile(path, []byte(body), 0600)
		if _, err := Open(t.Context(), Options{Path: path}); err == nil {
			t.Errorf("accepted %s", body)
		}
	}
}
