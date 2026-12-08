package acme

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// 调用方因 ctx 取消提前返回后，后台仍在收尾的签发必须继续占用锁，
// 下一次签发要等它结束，二者不能并发运行。
func TestRunObtainSerializesAfterCancellation(t *testing.T) {
	var running, maxRunning atomic.Int32
	release := make(chan struct{})
	started := make(chan struct{}, 2)
	e := newEnv(t, func(o *Options) {
		o.Obtain = func(ctx context.Context, _ ObtainRequest) (*Issued, error) {
			n := running.Add(1)
			defer running.Add(-1)
			for {
				old := maxRunning.Load()
				if n <= old || maxRunning.CompareAndSwap(old, n) {
					break
				}
			}
			started <- struct{}{}
			<-release // 模拟忽略 ctx、仍在后台收尾的 lego 调用
			return nil, context.Canceled
		}
	})

	ctx1, cancel1 := context.WithCancel(context.Background())
	done1 := make(chan error, 1)
	go func() { _, err := e.m.runObtain(ctx1, ObtainRequest{}); done1 <- err }()
	<-started
	cancel1()
	if err := <-done1; err == nil {
		t.Fatal("cancelled caller must return an error")
	}

	done2 := make(chan error, 1)
	go func() { _, err := e.m.runObtain(context.Background(), ObtainRequest{}); done2 <- err }()
	select {
	case <-started:
		t.Fatal("second obtain started while the first was still running in the background")
	case <-time.After(150 * time.Millisecond):
	}

	close(release)
	select {
	case <-done2:
	case <-time.After(3 * time.Second):
		t.Fatal("second obtain never ran after the first finished")
	}
	if got := maxRunning.Load(); got != 1 {
		t.Fatalf("obtain calls overlapped: max concurrent = %d", got)
	}
}
