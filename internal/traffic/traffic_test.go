package traffic

import (
	"bytes"
	"strings"
	"testing"
)

func TestCountersAndCopy(t *testing.T) {
	var c Counters
	done := c.Open()
	var dst bytes.Buffer
	n, err := Copy(&dst, strings.NewReader(strings.Repeat("x", 100_000)), c.AddIn)
	if err != nil || n != 100_000 || dst.Len() != 100_000 {
		t.Fatalf("copy: %d %v", n, err)
	}
	c.AddOut(42)
	if s := c.Snapshot(); s.BytesIn != 100_000 || s.BytesOut != 42 || s.Active != 1 || s.Total != 1 {
		t.Fatalf("snapshot %+v", s)
	}
	done()
	done() // 重复调用不应让计数变负
	if s := c.Snapshot(); s.Active != 0 || s.Total != 1 {
		t.Fatalf("after close %+v", s)
	}
	var nilCounters *Counters
	nilCounters.AddIn(1)
	nilCounters.Open()()
	if nilCounters.Snapshot() != (Snapshot{}) {
		t.Fatal("nil counters must be inert")
	}
}
