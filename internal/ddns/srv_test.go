package ddns

import (
	"strings"
	"sync/atomic"
	"testing"
)

func TestRuleSourceSyncsSRVWithMappedPort(t *testing.T) {
	var address atomic.Value
	address.Store("203.0.113.7:41000")
	h := newHarness(t, func(o *Options) {
		o.Rules = func() []RuleEndpoint {
			return []RuleEndpoint{{ID: "rule1", Name: "stun", Address: address.Load().(string)}}
		}
	})
	task := h.cfTask()
	task.Source = Source{Type: "rule", RuleID: "rule1"}
	task.Cloudflare.SRVNames = []string{"_http._tcp.home.example.com"}
	view, err := h.m.Create(task)
	if err != nil {
		t.Fatal(err)
	}
	h.cycleDone()
	srv := func() *cfRecord {
		h.cf.mu.Lock()
		defer h.cf.mu.Unlock()
		for _, rec := range h.cf.records {
			if rec.Type == "SRV" {
				copied := *rec
				return &copied
			}
		}
		return nil
	}
	got := srv()
	if got == nil || got.Name != "_http._tcp.home.example.com" || got.Data == nil ||
		got.Data.Port != 41000 || got.Data.Target != "home.example.com" {
		t.Fatalf("SRV not created: %+v", got)
	}
	records := h.view(view.Task.ID).Status.Records
	if len(records) != 2 || records[1].Type != "SRV" || records[1].IP != "home.example.com:41000" {
		t.Fatalf("record status %+v", records)
	}

	// 同一 IP、端口变化：A 记录不动，SRV 端口更新。
	address.Store("203.0.113.7:42000")
	if err := h.m.RunNow(view.Task.ID); err != nil {
		t.Fatal(err)
	}
	h.cycleDone()
	if got := srv(); got.Data.Port != 42000 {
		t.Fatalf("SRV port not updated: %+v", got.Data)
	}
}

func TestWebhookResendsWhenOnlyPortChanges(t *testing.T) {
	var address atomic.Value
	address.Store("203.0.113.7:41000")
	h := newHarness(t, func(o *Options) {
		o.Rules = func() []RuleEndpoint {
			return []RuleEndpoint{{ID: "rule1", Name: "stun", Address: address.Load().(string)}}
		}
	})
	task := hookTask()
	task.Source = Source{Type: "rule", RuleID: "rule1"}
	task.Webhook.URL = "https://dns.example.com/update?d=#{domain}&addr=#{address}"
	view, err := h.m.Create(task)
	if err != nil {
		t.Fatal(err)
	}
	h.cycleDone()
	address.Store("203.0.113.7:42000")
	if err := h.m.RunNow(view.Task.ID); err != nil {
		t.Fatal(err)
	}
	h.cycleDone()
	hooks := h.hooks()
	if len(hooks) != 2 || hooks[0].Port != 41000 || hooks[1].Port != 42000 {
		t.Fatalf("webhook deliveries %+v", hooks)
	}
}

func TestSRVValidation(t *testing.T) {
	for name, edit := range map[string]func(*Task){
		"需要规则来源": func(task *Task) { task.Cloudflare.SRVNames = []string{"_http._tcp.home.example.com"} },
		"名称格式": func(task *Task) {
			task.Source = Source{Type: "rule", RuleID: "r"}
			task.Cloudflare.SRVNames = []string{"http.home.example.com"}
		},
		"协议": func(task *Task) {
			task.Source = Source{Type: "rule", RuleID: "r"}
			task.Cloudflare.SRVNames = []string{"_http._sctp.home.example.com"}
		},
	} {
		task := cfTask()
		edit(&task)
		if err := task.normalize(nil, false); err == nil {
			t.Errorf("%s 应被拒绝", name)
		}
	}
	task := cfTask()
	task.Source = Source{Type: "rule", RuleID: "r"}
	task.Cloudflare.SRVNames = []string{" _Minecraft._TCP.MC.example.com. ", "_minecraft._tcp.mc.example.com"}
	if err := task.normalize(nil, false); err != nil || strings.Join(task.Cloudflare.SRVNames, ",") != "_minecraft._tcp.mc.example.com" {
		t.Fatalf("normalize: %v %v", task.Cloudflare.SRVNames, err)
	}
}
