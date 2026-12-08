package proxy

import (
	"fmt"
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
