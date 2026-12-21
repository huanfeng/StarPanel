package sysstat

import (
	"testing"
	"time"
)

func TestSamplerRatesAndRingBuffer(t *testing.T) {
	act := Activity{}
	s := New(time.Second, 3, func() Activity { return act })
	start := time.Now()
	s.sample(start)
	act = Activity{Connections: 4, BytesIn: 2000, BytesOut: 500}
	s.sample(start.Add(2 * time.Second))
	snap := s.Snapshot()
	if len(snap.History) != 2 {
		t.Fatalf("history %d, want 2", len(snap.History))
	}
	cur := snap.Current
	if cur.Connections != 4 || cur.InRate != 1000 || cur.OutRate != 250 {
		t.Fatalf("unexpected rates %+v", cur)
	}
	if cur.Heap == 0 || cur.GoMemory == 0 || cur.Goroutines == 0 || cur.CPU < 0 {
		t.Fatalf("runtime fields missing %+v", cur)
	}

	// 计数器归零（规则重启）时吞吐记为 0，不出现负数或巨大的回绕值。
	act = Activity{BytesIn: 10, BytesOut: 10}
	s.sample(start.Add(3 * time.Second))
	if c := s.Snapshot().Current; c.InRate != 0 || c.OutRate != 0 {
		t.Fatalf("counter reset must give zero rate, got %+v", c)
	}

	// 环形缓冲只保留最近 3 个点，且按时间顺序返回。
	s.sample(start.Add(4 * time.Second))
	history := s.Snapshot().History
	if len(history) != 3 || !history[0].At.Before(history[2].At) || !history[2].At.Equal(start.Add(4*time.Second).UTC()) {
		t.Fatalf("ring buffer order wrong: %v", history)
	}
}

func TestSnapshotDetails(t *testing.T) {
	s := New(0, 0, nil)
	busy := time.Now().Add(50 * time.Millisecond)
	s.sample(time.Now())
	for time.Now().Before(busy) { // 占用一点 CPU，确认累计 CPU 时间在增长
	}
	snap := s.Snapshot()
	if snap.Interval != DefaultInterval/time.Millisecond || snap.Process.PID == 0 || snap.Process.CPUSeconds <= 0 {
		t.Fatalf("process details missing: %+v", snap.Process)
	}
	if snap.Runtime.Version == "" || snap.Runtime.GOMAXPROCS == 0 || snap.Runtime.Memory == 0 || snap.Host.CPUs == 0 {
		t.Fatalf("runtime/host details missing: %+v %+v", snap.Runtime, snap.Host)
	}
}
