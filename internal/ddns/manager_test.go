package ddns

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"starpanel/internal/publish"
)

// harness 提供可控的 IP 查询服务、虚拟 Cloudflare、可手动触发的计时器。
type harness struct {
	t      *testing.T
	m      *Manager
	ip     atomic.Value // 当前 IP 查询服务返回的文本
	ipURL  string
	cfBase string
	cf     *fakeCF
	tick   chan time.Time
	delays chan time.Duration

	mu       sync.Mutex
	webhooks []publish.Update
	hookErr  error
	account  string
}

func newHarness(t *testing.T, extra func(*Options)) *harness {
	t.Helper()
	h := &harness{t: t, cf: newFakeCF(), tick: make(chan time.Time), delays: make(chan time.Duration, 64)}
	h.ip.Store("203.0.113.1")
	ipServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(h.ip.Load().(string)))
	}))
	t.Cleanup(ipServer.Close)
	h.ipURL = ipServer.URL
	cfServer := httptest.NewServer(h.cf.handler(t))
	t.Cleanup(cfServer.Close)
	h.cfBase = cfServer.URL + "/client/v4"
	opts := Options{
		Path: filepath.Join(t.TempDir(), "ddns.json"), CloudflareBase: h.cfBase,
		Interfaces: func() []NetInterface { return nil },
		After: func(d time.Duration) <-chan time.Time {
			h.delays <- d
			return h.tick
		},
	}
	if extra != nil {
		extra(&opts)
	}
	m, err := Open(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	account, err := m.CreateAccount(Account{Name: "测试账号", Provider: "cloudflare", APIToken: ptr(testToken)})
	if err != nil {
		t.Fatal(err)
	}
	h.account = account.ID
	m.sendWebhook = func(_ context.Context, w publish.Webhook, u publish.Update, _ func(publish.WebhookAttempt)) (publish.WebhookResult, error) {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.hookErr != nil {
			return publish.WebhookResult{}, h.hookErr
		}
		h.webhooks = append(h.webhooks, u)
		return publish.WebhookResult{OK: true}, nil
	}
	h.m = m
	return h
}

// cycleDone 等待一次检测完成（运行循环在每次检测后请求计时器）。
func (h *harness) cycleDone() time.Duration {
	h.t.Helper()
	select {
	case d := <-h.delays:
		return d
	case <-time.After(5 * time.Second):
		h.t.Fatal("timed out waiting for DDNS cycle")
		return 0
	}
}

func (h *harness) fire() {
	h.t.Helper()
	select {
	case h.tick <- time.Time{}:
	case <-time.After(5 * time.Second):
		h.t.Fatal("runner is not waiting")
	}
}

func (h *harness) view(id string) View {
	for _, v := range h.m.List() {
		if v.Task.ID == id {
			return v
		}
	}
	h.t.Fatal("task not found")
	return View{}
}

func (h *harness) hooks() []publish.Update {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.webhooks)
}

func (h *harness) cfTask() Task {
	task := cfTask()
	task.Domains = []string{"home.example.com"}
	task.Source = Source{Type: "http", HTTPURLs: []string{h.ipURL}}
	task.Account = h.account
	return task
}

func (h *harness) kinds(id string) []string {
	events, err := h.m.Logs(id)
	if err != nil {
		h.t.Fatal(err)
	}
	var kinds []string
	for _, e := range events {
		kinds = append(kinds, e.Kind)
	}
	return kinds
}

func TestCloudflareTaskDetectsChangeOnlyUpdatesWhenNeeded(t *testing.T) {
	h := newHarness(t, nil)
	view, err := h.m.Create(h.cfTask())
	if err != nil {
		t.Fatal(err)
	}
	id := view.Task.ID
	if d := h.cycleDone(); d != 300*time.Second {
		t.Fatalf("delay %v", d)
	}
	v := h.view(id)
	if v.Status.Phase != "ok" || v.Status.LastResult != "updated" || v.Status.IPv4 != "203.0.113.1" ||
		len(v.Status.Records) != 1 || v.Status.Records[0].Result != "created" || v.Status.UpdatedAt.IsZero() {
		t.Fatalf("after first cycle: %+v", v.Status)
	}
	requests := len(h.cf.requests)

	// IP 未变：不再请求 Cloudflare。
	h.fire()
	h.cycleDone()
	if len(h.cf.requests) != requests {
		t.Fatalf("provider called although IP unchanged: %v", h.cf.requests[requests:])
	}
	if v := h.view(id); v.Status.LastResult != "unchanged" {
		t.Fatalf("last result %q", v.Status.LastResult)
	}

	// IP 变化：更新记录并写 ip_changed / updated 事件。
	h.ip.Store("203.0.113.2")
	h.fire()
	h.cycleDone()
	v = h.view(id)
	if v.Status.LastResult != "updated" || v.Status.IPv4 != "203.0.113.2" || v.Status.Records[0].Result != "updated" {
		t.Fatalf("after change: %+v", v.Status)
	}
	for _, rec := range h.cf.records {
		if rec.Content != "203.0.113.2" {
			t.Fatalf("record not updated: %+v", rec)
		}
	}
	kinds := h.kinds(id)
	for _, want := range []string{"ip_changed", "updated", "unchanged"} {
		if !slices.Contains(kinds, want) {
			t.Fatalf("missing %s event in %v", want, kinds)
		}
	}
}

func TestRunNowForcesProviderCall(t *testing.T) {
	h := newHarness(t, nil)
	view, _ := h.m.Create(func() Task { task := h.cfTask(); task.Interval = 3600; return task }())
	h.cycleDone()
	requests := len(h.cf.requests)
	if err := h.m.RunNow(view.Task.ID); err != nil {
		t.Fatal(err)
	}
	h.cycleDone()
	if len(h.cf.requests) <= requests {
		t.Fatal("RunNow did not contact provider")
	}
	if err := h.m.RunNow("nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v", err)
	}
	if v, err := h.m.SetEnabled(view.Task.ID, false); err != nil || v.Status.Phase != "disabled" {
		t.Fatalf("%v %v", v.Status, err)
	}
	if err := h.m.RunNow(view.Task.ID); err == nil {
		t.Fatal("RunNow on disabled task should fail")
	}
}

func TestFailureBacksOffAndRecovers(t *testing.T) {
	h := newHarness(t, nil)
	h.cf.failWith = "server exploded " + testToken
	task := h.cfTask()
	task.Interval = 60
	view, err := h.m.Create(task)
	if err != nil {
		t.Fatal(err)
	}
	var delays []time.Duration
	delays = append(delays, h.cycleDone())
	for range 3 {
		h.fire()
		delays = append(delays, h.cycleDone())
	}
	want := []time.Duration{10 * time.Second, 20 * time.Second, 40 * time.Second, 60 * time.Second}
	if !slices.Equal(delays, want) {
		t.Fatalf("delays %v, want %v", delays, want)
	}
	v := h.view(view.Task.ID)
	if v.Status.Phase != "error" || v.Status.LastResult != "error" || strings.Contains(v.Status.Error, testToken) ||
		v.Status.Records[0].Result != "error" {
		t.Fatalf("failed status: %+v", v.Status)
	}
	events, _ := h.m.Logs(view.Task.ID)
	for _, e := range events {
		if strings.Contains(e.Message, testToken) {
			t.Fatalf("token leaked in log: %q", e.Message)
		}
	}
	// 恢复后回到常规间隔并清除错误。
	h.cf.mu.Lock()
	h.cf.failWith = ""
	h.cf.mu.Unlock()
	h.fire()
	if d := h.cycleDone(); d != 60*time.Second {
		t.Fatalf("delay after recovery %v", d)
	}
	if v := h.view(view.Task.ID); v.Status.Phase != "ok" || v.Status.Error != "" || v.Status.Records[0].Error != "" {
		t.Fatalf("recovered status: %+v", v.Status)
	}
}

func TestBackoffFunction(t *testing.T) {
	cases := []struct {
		fails, interval int
		want            time.Duration
	}{
		{1, 300, 10 * time.Second}, {2, 300, 20 * time.Second}, {6, 300, 300 * time.Second},
		{50, 300, 300 * time.Second}, {1, 30, 10 * time.Second}, {3, 30, 30 * time.Second},
	}
	for _, c := range cases {
		if got := backoff(c.fails, c.interval); got != c.want {
			t.Errorf("backoff(%d,%d)=%v want %v", c.fails, c.interval, got, c.want)
		}
	}
}

func TestWebhookProviderSendsPerDomainAndOnlyOnChange(t *testing.T) {
	h := newHarness(t, nil)
	task := hookTask()
	task.Domains = []string{"a.example.com", "b.example.com"}
	task.Source = Source{Type: "http", HTTPURLs: []string{h.ipURL}}
	view, err := h.m.Create(task)
	if err != nil {
		t.Fatal(err)
	}
	h.cycleDone()
	got := h.hooks()
	if len(got) != 2 || got[0].Domain != "a.example.com" || got[1].Domain != "b.example.com" ||
		got[0].Address != "203.0.113.1" || got[0].IPVersion != "ipv4" || got[0].RuleID != view.Task.ID {
		t.Fatalf("deliveries: %+v", got)
	}
	h.fire()
	h.cycleDone()
	if len(h.hooks()) != 2 {
		t.Fatal("webhook re-sent without change")
	}
	h.ip.Store("203.0.113.9")
	h.fire()
	h.cycleDone()
	if got := h.hooks(); len(got) != 4 || got[3].Address != "203.0.113.9" {
		t.Fatalf("deliveries after change: %+v", got)
	}
}

func TestWebhookFailureIsRetriedAfterBackoff(t *testing.T) {
	h := newHarness(t, nil)
	h.hookErr = errors.New("Webhook 服务器拒绝连接")
	task := hookTask()
	task.Source = Source{Type: "http", HTTPURLs: []string{h.ipURL}}
	task.Domains = []string{"a.example.com"}
	view, _ := h.m.Create(task)
	if d := h.cycleDone(); d != 10*time.Second {
		t.Fatalf("delay %v", d)
	}
	if v := h.view(view.Task.ID); v.Status.Phase != "error" || !strings.Contains(v.Status.Error, "拒绝连接") {
		t.Fatalf("%+v", v.Status)
	}
	h.mu.Lock()
	h.hookErr = nil
	h.mu.Unlock()
	h.fire()
	h.cycleDone()
	if len(h.hooks()) != 1 || h.view(view.Task.ID).Status.Phase != "ok" {
		t.Fatalf("not retried: %d hooks", len(h.hooks()))
	}
}

func TestBothVersionsMaintainedIndependently(t *testing.T) {
	h := newHarness(t, func(o *Options) {
		o.Interfaces = func() []NetInterface {
			return []NetInterface{{Name: "eth0", Addresses: []string{"203.0.113.5", "2001:db8::5"}}}
		}
	})
	task := h.cfTask()
	task.IPVersion = "both"
	task.Source = Source{Type: "interface", Interface: "eth0"}
	view, err := h.m.Create(task)
	if err != nil {
		t.Fatal(err)
	}
	h.cycleDone()
	v := h.view(view.Task.ID)
	if v.Status.IPv4 != "203.0.113.5" || v.Status.IPv6 != "2001:db8::5" || len(v.Status.Records) != 2 ||
		v.Status.Records[0].Type != "A" || v.Status.Records[1].Type != "AAAA" {
		t.Fatalf("%+v", v.Status)
	}
	if len(h.cf.records) != 2 {
		t.Fatalf("records: %+v", h.cf.records)
	}
}

func TestBothWithMissingIPv6IsPartial(t *testing.T) {
	h := newHarness(t, func(o *Options) {
		o.Interfaces = func() []NetInterface {
			return []NetInterface{{Name: "eth0", Addresses: []string{"203.0.113.5", "fe80::1"}}}
		}
	})
	task := h.cfTask()
	task.IPVersion = "both"
	task.Source = Source{Type: "interface", Interface: "eth0"}
	view, _ := h.m.Create(task)
	h.cycleDone()
	v := h.view(view.Task.ID)
	if v.Status.LastResult != "partial" || v.Status.Phase != "error" || len(v.Status.Records) != 1 || len(h.cf.records) != 1 {
		t.Fatalf("%+v", v.Status)
	}
}

func TestUnverifiedRuleDoesNotUpdate(t *testing.T) {
	var verified atomic.Bool
	h := newHarness(t, func(o *Options) {
		o.Rules = func() []RuleEndpoint {
			return []RuleEndpoint{{ID: "rule1", Name: "stun", Address: "203.0.113.7:41000", Verified: verified.Load(), Probed: true}}
		}
	})
	task := h.cfTask()
	task.Source = Source{Type: "rule", RuleID: "rule1"}
	view, _ := h.m.Create(task)
	h.cycleDone()
	if len(h.cf.requests) != 0 || h.view(view.Task.ID).Status.Phase != "error" {
		t.Fatalf("provider contacted for unverified rule: %v", h.cf.requests)
	}
	verified.Store(true)
	h.fire()
	h.cycleDone()
	v := h.view(view.Task.ID)
	if v.Status.Phase != "ok" || v.Status.IPv4 != "203.0.113.7" || len(h.cf.records) != 1 {
		t.Fatalf("%+v", v.Status)
	}
}

func TestUpdateRestartsTaskWithAccountToken(t *testing.T) {
	h := newHarness(t, nil)
	view, _ := h.m.Create(h.cfTask())
	h.cycleDone()
	next := h.cfTask()
	next.Name = "renamed"
	updated, err := h.m.Update(view.Task.ID, next)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Task.Name != "renamed" || updated.Task.Account != h.account {
		t.Fatalf("%+v", updated.Task)
	}
	h.cycleDone() // 新运行循环立即检测，凭账号里的 Token 才能通过 Cloudflare 鉴权
	if v := h.view(view.Task.ID); v.Status.Phase != "ok" {
		t.Fatalf("restarted task failed: %+v", v.Status)
	}
	if _, err := h.m.Update("missing", next); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v", err)
	}
}

func TestDeleteRemovesTaskAndLogs(t *testing.T) {
	h := newHarness(t, nil)
	task := h.cfTask()
	task.Enabled = false
	view, _ := h.m.Create(task)
	if err := h.m.Delete(view.Task.ID); err != nil {
		t.Fatal(err)
	}
	if len(h.m.List()) != 0 {
		t.Fatal("task still listed")
	}
	if _, err := h.m.Logs(view.Task.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v", err)
	}
	if err := h.m.Delete(view.Task.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v", err)
	}
}

func TestTaskLimitAndConflicts(t *testing.T) {
	h := newHarness(t, nil)
	task := h.cfTask()
	task.Enabled = false
	for i := range maxTasks {
		task.Name = "t"
		task.Domains = []string{strings.Repeat("a", i+1) + ".example.com"}
		if _, err := h.m.Create(task); err != nil {
			t.Fatalf("create %d: %v", i, err)
		}
	}
	if _, err := h.m.Create(task); err == nil {
		t.Fatal("33rd task accepted")
	}

	h2 := newHarness(t, nil)
	a := h2.cfTask()
	if _, err := h2.m.Create(a); err != nil {
		t.Fatal(err)
	}
	if _, err := h2.m.Create(a); err == nil || !strings.Contains(err.Error(), "相同") {
		t.Fatalf("conflicting Cloudflare task accepted: %v", err)
	}
	a.IPVersion = "ipv6"
	a.Source = Source{Type: "http", HTTPURLs: []string{h2.ipURL}}
	if _, err := h2.m.Create(a); err != nil {
		t.Fatalf("disjoint IP versions should coexist: %v", err)
	}
}

func TestCreateValidatesInterfaceExists(t *testing.T) {
	h := newHarness(t, func(o *Options) {
		o.Interfaces = func() []NetInterface { return []NetInterface{{Name: "eth0"}} }
	})
	task := h.cfTask()
	task.Enabled = false
	task.Source = Source{Type: "interface", Interface: "wlan9"}
	if _, err := h.m.Create(task); err == nil {
		t.Fatal("missing interface accepted")
	}
}

func TestReloadedEnabledTaskRunsAgain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ddns.json")
	h := newHarness(t, func(o *Options) { o.Path = path })
	_, _ = h.m.Create(h.cfTask())
	h.cycleDone()
	h.m.Close()

	delays := make(chan time.Duration, 8)
	m2, err := Open(t.Context(), Options{
		Path: path, CloudflareBase: h.cfBase,
		After: func(d time.Duration) <-chan time.Time { delays <- d; return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()
	select {
	case <-delays:
	case <-time.After(5 * time.Second):
		t.Fatal("reloaded task did not run")
	}
	if v := m2.List()[0]; v.Status.Phase != "ok" || v.Status.Records[0].Result != "unchanged" {
		t.Fatalf("%+v", v.Status)
	}
}
