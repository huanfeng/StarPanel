package proxy

import (
	"fmt"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func countDerives(t *testing.T) *atomic.Int64 {
	t.Helper()
	var n atomic.Int64
	orig := deriveKey
	deriveKey = func(pass string, salt []byte, iter int) ([]byte, error) {
		n.Add(1)
		return orig(pass, salt, iter)
	}
	t.Cleanup(func() { deriveKey = orig })
	return &n
}

func authEnv(t *testing.T, clock *fakeClock) (*testEnv, string) {
	be := echoBackend(t)
	e := newEnv(t, func(o *Options) { o.Now = clock.now })
	pw := "hunter2"
	e.addSite(be.URL, func(s *Site) { s.Access.BasicAuth = &BasicAuth{Username: "alice", Password: &pw} })
	return e, e.front().URL
}

func attempt(t *testing.T, base, user, pass string) *http.Response {
	t.Helper()
	resp, _ := get(t, base, "app.example.com", "/", func(r *http.Request) { r.SetBasicAuth(user, pass) })
	return resp
}

func TestBruteForceLockoutSkipsPBKDF2(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_000_000, 0)}
	e, base := authEnv(t, clock)
	n := countDerives(t)
	for i := range authFailThreshold {
		if c := attempt(t, base, "alice", fmt.Sprint("bad", i)).StatusCode; c != 401 {
			t.Fatalf("第 %d 次: %d", i, c)
		}
	}
	if n.Load() != authFailThreshold {
		t.Fatalf("derive %d", n.Load())
	}
	resp := attempt(t, base, "alice", "bad")
	if resp.StatusCode != 429 || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("%d %v", resp.StatusCode, resp.Header)
	}
	// 锁定期内即便密码正确、不存在的用户名，也不执行 PBKDF2。
	for _, creds := range [][2]string{{"alice", "hunter2"}, {"nobody", "x"}} {
		if c := attempt(t, base, creds[0], creds[1]).StatusCode; c != 429 {
			t.Fatalf("%v: %d", creds, c)
		}
	}
	if n.Load() != authFailThreshold {
		t.Fatalf("锁定期内不应执行 PBKDF2: %d", n.Load())
	}
	// 锁定期满后恢复。
	clock.add(authLockDuration + time.Second)
	if c := attempt(t, base, "alice", "hunter2").StatusCode; c != 200 {
		t.Fatalf("锁定过期后应恢复: %d", c)
	}
	_ = e
}

func TestLockoutNotBypassedByCacheHit(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_000_000, 0)}
	_, base := authEnv(t, clock)
	if c := attempt(t, base, "alice", "hunter2").StatusCode; c != 200 { // 写入缓存
		t.Fatal(c)
	}
	for range authFailThreshold {
		attempt(t, base, "alice", "bad")
	}
	// 成功后计数清零，所以前面 5 次失败才会锁定；此时正确凭据也应被拒。
	if c := attempt(t, base, "alice", "hunter2").StatusCode; c != 429 {
		t.Fatalf("缓存命中不应绕过锁定: %d", c)
	}
}

// 成功登录不能清零失败计数：否则持有任一合法凭据的攻击者可穿插成功登录无限猜测。
func TestSuccessDoesNotResetFailureCount(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_000_000, 0)}
	_, base := authEnv(t, clock)
	for range authFailThreshold - 1 {
		attempt(t, base, "alice", "bad")
	}
	if c := attempt(t, base, "alice", "hunter2").StatusCode; c != 200 {
		t.Fatal(c)
	}
	attempt(t, base, "alice", "bad") // 第 5 次失败仍应触发锁定
	if c := attempt(t, base, "alice", "bad").StatusCode; c != 429 {
		t.Fatalf("成功登录不应清零失败计数，期望 429，得到 %d", c)
	}
}

// 表被锁定项占满后，无法登记的新来源共享失败预算，用尽即 fail-closed。
func TestLimiterOverflowFailsClosed(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_000_000, 0)}
	l := newAuthLimiter(clock.now)
	l.max = 4
	for i := range 4 {
		for range authFailThreshold {
			l.fail(fmt.Sprint("lock", i))
		}
	}
	if _, blocked := l.blocked("newcomer-0"); blocked {
		t.Fatal("预算未用尽前不应拦截")
	}
	for i := range authOverflowBudget {
		l.fail(fmt.Sprint("newcomer-", i))
	}
	if len(l.entries) != 4 {
		t.Fatalf("不应登记新来源: %d", len(l.entries))
	}
	if _, blocked := l.overflowBlocked("never-seen"); !blocked {
		t.Fatal("预算用尽后，无法登记的新来源应被拒绝")
	}
	for i := range 4 {
		if _, ok := l.blocked(fmt.Sprint("lock", i)); !ok {
			t.Fatalf("lock%d 丢失", i)
		}
	}
	clock.add(authLockDuration + authFailWindow + time.Second)
	if _, blocked := l.overflowBlocked("never-seen"); blocked {
		t.Fatal("窗口与锁定期过后应恢复")
	}
}

// 攻击者占满状态表后，合法用户（凭据已被验证过）仍能通过；猜测则被拒绝。
func TestOverflowStillAdmitsVerifiedCredentials(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_000_000, 0)}
	e, base := authEnv(t, clock)
	if c := attempt(t, base, "alice", "hunter2").StatusCode; c != 200 { // 先成功一次，写入缓存
		t.Fatal(c)
	}
	// 模拟状态表被锁定项占满且共享预算已用尽。
	l := e.m.limiter
	l.max = 2
	for i := range 2 {
		for range authFailThreshold {
			l.fail(fmt.Sprint("lock", i))
		}
	}
	for i := range authOverflowBudget {
		l.fail(fmt.Sprint("x", i))
	}
	n := countDerives(t)
	if c := attempt(t, base, "alice", "hunter2").StatusCode; c != 200 {
		t.Fatalf("已验证的凭据应在溢出时仍可通过: %d", c)
	}
	if c := attempt(t, base, "alice", "wrong-guess").StatusCode; c != 429 {
		t.Fatalf("猜测应被拒绝: %d", c)
	}
	if c := attempt(t, base, "mallory", "hunter2").StatusCode; c != 429 {
		t.Fatalf("未验证过的用户名/密码组合应被拒绝: %d", c)
	}
	if n.Load() != 0 {
		t.Fatalf("溢出期间不应为被拒绝的请求执行 PBKDF2: %d", n.Load())
	}
}

func TestMissingCredentialsNotCounted(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_000_000, 0)}
	_, base := authEnv(t, clock)
	for range authFailThreshold * 2 {
		if resp, _ := get(t, base, "app.example.com", "/", nil); resp.StatusCode != 401 {
			t.Fatal(resp.StatusCode)
		}
	}
	if c := attempt(t, base, "alice", "hunter2").StatusCode; c != 200 {
		t.Fatal(c)
	}
}

func TestFailureWindowExpires(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_000_000, 0)}
	_, base := authEnv(t, clock)
	for range authFailThreshold - 1 {
		attempt(t, base, "alice", "bad")
	}
	clock.add(authFailWindow + time.Second)
	if c := attempt(t, base, "alice", "bad").StatusCode; c != 401 {
		t.Fatalf("窗口过期后计数应重置: %d", c)
	}
}

func TestPBKDF2ConcurrencyLimit(t *testing.T) {
	var started atomic.Int64
	release := make(chan struct{})
	orig := deriveKey
	deriveKey = func(pass string, salt []byte, iter int) ([]byte, error) {
		started.Add(1)
		<-release
		return orig(pass, salt, iter)
	}
	t.Cleanup(func() { deriveKey = orig })

	h, _ := hashPassword("pw")
	c, _ := newBasicChecker(&BasicAuth{Username: "u", PasswordHash: h})
	sem := make(chan struct{}, authMaxConcurrent)
	var wg sync.WaitGroup
	for i := range authMaxConcurrent {
		wg.Go(func() { c.check("u", fmt.Sprint("x", i), sem) })
	}
	deadline := time.Now().Add(3 * time.Second)
	for started.Load() < authMaxConcurrent && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := c.check("u", "overflow", sem); got != authBusy {
		t.Fatalf("名额用尽应返回 busy，得到 %v", got)
	}
	if started.Load() != authMaxConcurrent {
		t.Fatal("busy 请求不应执行 PBKDF2")
	}
	close(release)
	wg.Wait()
	if got := c.check("u", "pw", sem); got != authOK {
		t.Fatalf("名额释放后应恢复: %v", got)
	}
}

func TestBusyReturns503AndIsNotCountedAsFailure(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_000_000, 0)}
	e, base := authEnv(t, clock)
	for range authMaxConcurrent {
		e.m.authSem <- struct{}{}
	}
	for range authFailThreshold * 2 {
		resp := attempt(t, base, "alice", "bad")
		if resp.StatusCode != 503 || resp.Header.Get("Retry-After") == "" {
			t.Fatalf("%d", resp.StatusCode)
		}
	}
	for range authMaxConcurrent {
		<-e.m.authSem
	}
	if c := attempt(t, base, "alice", "hunter2").StatusCode; c != 200 {
		t.Fatalf("503 不应计入失败: %d", c)
	}
}

func TestLimiterTableFullKeepsLockedEntries(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_000_000, 0)}
	l := newAuthLimiter(clock.now)
	l.max = 16
	for range authFailThreshold {
		l.fail("locked-ip")
	}
	if _, ok := l.blocked("locked-ip"); !ok {
		t.Fatal("应已锁定")
	}
	for i := range 1000 { // 大量不同来源
		clock.add(time.Millisecond)
		l.fail(fmt.Sprint("attacker-", i))
	}
	if _, ok := l.blocked("locked-ip"); !ok {
		t.Fatal("大量来源不应冲掉已有的锁定记录")
	}
	if len(l.entries) > l.max {
		t.Fatalf("表超过上限: %d", len(l.entries))
	}
	// 全部是锁定项时丢弃新项，而不是清空。
	l2 := newAuthLimiter(clock.now)
	l2.max = 4
	for i := range 4 {
		for range authFailThreshold {
			l2.fail(fmt.Sprint("lock", i))
		}
	}
	for range authFailThreshold {
		l2.fail("newcomer")
	}
	if len(l2.entries) != 4 {
		t.Fatalf("%d", len(l2.entries))
	}
	for i := range 4 {
		if _, ok := l2.blocked(fmt.Sprint("lock", i)); !ok {
			t.Fatalf("lock%d 丢失", i)
		}
	}
	// 过期项被惰性清理，腾出空间。
	clock.add(authLockDuration + authFailWindow + time.Second)
	l2.fail("newcomer")
	if _, ok := l2.entries["newcomer"]; !ok {
		t.Fatal("过期项应被清理以容纳新项")
	}
}

func TestLimiterKeyIPv6Aggregation(t *testing.T) {
	a := limiterKey(netip.MustParseAddr("2001:db8:1:2::1"))
	b := limiterKey(netip.MustParseAddr("2001:db8:1:2:ffff:ffff:ffff:ffff"))
	c := limiterKey(netip.MustParseAddr("2001:db8:1:3::1"))
	if a != b || a == c {
		t.Fatalf("%s %s %s", a, b, c)
	}
	if limiterKey(netip.MustParseAddr("::ffff:1.2.3.4")) != "1.2.3.4" {
		t.Fatal("IPv4 映射地址应还原为 IPv4")
	}
	clock := &fakeClock{t: time.Unix(1, 0)}
	l := newAuthLimiter(clock.now)
	for i := range authFailThreshold {
		l.fail(limiterKey(netip.MustParseAddr(fmt.Sprintf("2001:db8:1:2::%x", i+1))))
	}
	if _, ok := l.blocked(b); !ok {
		t.Fatal("同 /64 的不同地址应共享失败计数")
	}
}
