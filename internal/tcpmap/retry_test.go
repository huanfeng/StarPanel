package tcpmap

import (
	"testing"
	"time"
)

func TestNextWaitRetriesQuicklyThenReturnsToInterval(t *testing.T) {
	interval := 15 * time.Second
	failures := 0
	var waits []time.Duration
	for range 5 {
		var wait time.Duration
		wait, failures = NextWait(interval, failures, true)
		waits = append(waits, wait)
	}
	want := []time.Duration{FastRetryDelay, FastRetryDelay, FastRetryDelay, interval, interval}
	for i := range want {
		if waits[i] != want[i] {
			t.Fatalf("waits = %v, want %v", waits, want)
		}
	}
	if wait, next := NextWait(interval, failures, false); wait != interval || next != 0 {
		t.Fatalf("success must reset: %v %d", wait, next)
	}
	// 检测间隔本身比快速重试还短时，不应反而变慢。
	if wait, _ := NextWait(2*time.Second, 0, true); wait != 2*time.Second {
		t.Fatalf("short interval slowed down: %v", wait)
	}
}
