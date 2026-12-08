package proxy

import (
	"net/netip"
	"sync"
	"time"
)

const (
	authFailThreshold = 5
	authFailWindow    = 60 * time.Second
	authLockDuration  = 5 * time.Minute
	authMaxEntries    = 4096
	authMaxConcurrent = 4
	// 状态表被锁定项占满、无法再记录新来源时，这类来源共享的失败预算（每个窗口）。
	// 用尽后对"无法记录的来源"一律拒绝，避免分布式猜测在表满时绕过限速。
	authOverflowBudget = 20
)

type limitEntry struct {
	fails       int
	windowStart time.Time
	lockedUntil time.Time
	touched     time.Time
}

// authLimiter 按客户端（IPv6 按 /64 归并）限制 Basic 认证失败次数。
// 状态表有固定上限：满时先惰性清理过期项，再淘汰最旧的未锁定项；
// 若全是锁定项则不登记新项（绝不整表清空，锁定记录不会被大量来源冲掉），
// 并让这类来源共享一个失败预算，用尽后一律拒绝。
// 认证成功不会清除失败计数：否则持有任一合法凭据的攻击者可以靠穿插成功登录无限重置自己的计数。
type authLimiter struct {
	now       func() time.Time
	threshold int
	window    time.Duration
	lock      time.Duration
	max       int

	mu      sync.Mutex
	entries map[string]*limitEntry

	overflowFails int
	overflowStart time.Time
}

func newAuthLimiter(now func() time.Time) *authLimiter {
	return &authLimiter{now: now, threshold: authFailThreshold, window: authFailWindow,
		lock: authLockDuration, max: authMaxEntries, entries: map[string]*limitEntry{}}
}

// limiterKey 把客户端地址归并为限速键。
func limiterKey(ip netip.Addr) string {
	ip = ip.Unmap()
	if ip.Is4() {
		return ip.String()
	}
	p, _ := ip.Prefix(64)
	return p.String()
}

func (l *authLimiter) expired(e *limitEntry, now time.Time) bool {
	return !now.Before(e.lockedUntil) && now.Sub(e.windowStart) >= l.window
}

// blocked 返回该键是否处于锁定期及剩余时间。
func (l *authLimiter) blocked(key string) (time.Duration, bool) {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.entries[key]
	if e == nil {
		return 0, false
	}
	if now.Before(e.lockedUntil) {
		return e.lockedUntil.Sub(now), true
	}
	if l.expired(e, now) {
		delete(l.entries, key)
	}
	return 0, false
}

func (l *authLimiter) fail(key string) {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.entries[key]
	if e == nil {
		if len(l.entries) >= l.max && !l.makeRoom(now) {
			l.noteOverflow(now)
			return
		}
		e = &limitEntry{windowStart: now}
		l.entries[key] = e
	}
	if !now.Before(e.lockedUntil) && !e.lockedUntil.IsZero() { // 锁定已过期，重新计数
		e.fails, e.windowStart, e.lockedUntil = 0, now, time.Time{}
	}
	if now.Sub(e.windowStart) >= l.window {
		e.fails, e.windowStart = 0, now
	}
	e.fails++
	e.touched = now
	if e.fails >= l.threshold {
		e.lockedUntil = now.Add(l.lock)
	}
}

// overflowBlocked 报告该来源是否属于"表已满、共享预算已用尽"而无法登记的来源。
// 它与 blocked 分开：这类来源并没有被证明在猜测，调用方应允许已被验证过的凭据通过。
func (l *authLimiter) overflowBlocked(key string) (time.Duration, bool) {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, tracked := l.entries[key]; tracked {
		return 0, false
	}
	if len(l.entries) >= l.max && l.overflowFails >= authOverflowBudget && now.Sub(l.overflowStart) < l.window {
		return l.window - now.Sub(l.overflowStart), true
	}
	return 0, false
}

// noteOverflow 记录一次"无法登记来源"的失败，供 blocked 判定共享预算是否用尽。
func (l *authLimiter) noteOverflow(now time.Time) {
	if now.Sub(l.overflowStart) >= l.window {
		l.overflowFails, l.overflowStart = 0, now
	}
	l.overflowFails++
}

// makeRoom 在表满时腾出一个位置；无法腾出（全部处于锁定期）返回 false。
func (l *authLimiter) makeRoom(now time.Time) bool {
	var oldestKey string
	var oldest time.Time
	for k, e := range l.entries {
		if l.expired(e, now) {
			delete(l.entries, k)
			continue
		}
		if now.Before(e.lockedUntil) {
			continue
		}
		if oldestKey == "" || e.touched.Before(oldest) {
			oldestKey, oldest = k, e.touched
		}
	}
	if len(l.entries) < l.max {
		return true
	}
	if oldestKey == "" {
		return false
	}
	delete(l.entries, oldestKey)
	return true
}
