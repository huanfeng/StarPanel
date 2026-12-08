package proxy

import (
	"crypto/tls"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestEventLogRingAndRateLimit(t *testing.T) {
	now := time.Unix(1000, 0)
	l := newEventLog(func() time.Time { return now })
	for i := range maxEvents + 20 {
		l.add("info", "k", fmt.Sprint(i))
	}
	list := l.list()
	if len(list) != maxEvents || list[0].Message != "20" || list[len(list)-1].Message != fmt.Sprint(maxEvents+19) {
		t.Fatalf("%d %v", len(list), list[0])
	}
	before := len(l.list())
	if !l.addLimited("x", "error", "up", "first") || l.addLimited("x", "error", "up", "dup") {
		t.Fatal("同一 key 在窗口内只应记录一次")
	}
	if !l.addLimited("y", "error", "up", "other key") {
		t.Fatal("不同 key 不受限")
	}
	now = now.Add(limitedLogWindow + time.Second)
	if !l.addLimited("x", "error", "up", "again") {
		t.Fatal("窗口过后应再次记录")
	}
	if len(l.list()) != min(before+3, maxEvents) {
		t.Fatalf("%d", len(l.list()))
	}
	long := make([]byte, 5000)
	l.add("info", "k", string(long))
	if got := l.list(); len(got[len(got)-1].Message) != maxEventBytes {
		t.Fatal("消息应被截断")
	}
}

func TestLimitedLogTableIsBoundedAndNeverCleared(t *testing.T) {
	now := time.Unix(1000, 0)
	l := newEventLog(func() time.Time { return now })
	l.addLimited("upstream:A", "error", "up", "first")
	for i := range maxLimitKeys * 3 {
		now = now.Add(time.Millisecond)
		l.addLimited(fmt.Sprint("other:", i), "error", "up", "x")
	}
	if len(l.last) > maxLimitKeys {
		t.Fatalf("限频表超过上限: %d", len(l.last))
	}
	// 最近的分类仍在限频中（没有被整表清空）。
	last := fmt.Sprint("other:", maxLimitKeys*3-1)
	if l.addLimited(last, "error", "up", "dup") {
		t.Fatal("最近记录的 key 应仍处于限频窗口")
	}
}

func TestCertLogsDoNotGrowWithAttackerSNI(t *testing.T) {
	e := newEnv(t, nil)
	for i := range 1000 {
		_, _ = e.m.certs.GetCertificate(&tls.ClientHelloInfo{ServerName: fmt.Sprintf("evil%d.example.com", i)})
	}
	if len(e.m.log.last) > 2 {
		t.Fatalf("不同 SNI 不应增加限频 key: %d", len(e.m.log.last))
	}
	n := 0
	for _, ev := range e.m.Logs() {
		if ev.Kind == "cert" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("同一分类应限频为 1 条: %d", n)
	}
}

func TestSafeTextAndLogInjection(t *testing.T) {
	got := safeText("evil\r\n[ERROR] forged\x00" + strings.Repeat("a", 500))
	if len(got) > maxUntrustedBytes || strings.ContainsAny(got, "\r\n\x00") {
		t.Fatalf("%q", got)
	}
	e := newEnv(t, nil)
	_, _ = e.m.certs.GetCertificate(&tls.ClientHelloInfo{ServerName: "a\nb.example.com"})
	for _, ev := range e.m.Logs() {
		if strings.ContainsAny(ev.Message, "\r\n") {
			t.Fatalf("日志消息含换行: %q", ev.Message)
		}
	}
	l := newEventLog(time.Now)
	l.add("info", "k", "line1\nline2")
	if strings.Contains(l.list()[0].Message, "\n") {
		t.Fatal("add 应过滤换行")
	}
}
