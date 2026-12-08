package proxy

import (
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	maxEvents         = 300
	maxEventBytes     = 1024
	limitedLogWindow  = 30 * time.Second
	maxLimitKeys      = 256
	maxUntrustedBytes = 128
)

// Event 是一条运行日志。
type Event struct {
	At      time.Time `json:"at"`
	Level   string    `json:"level"`
	Kind    string    `json:"kind"`
	Message string    `json:"message"`
}

// eventLog 是内存环形日志，附带按 key 的限频。
type eventLog struct {
	now    func() time.Time
	mu     sync.Mutex
	events []Event
	last   map[string]time.Time
}

func newEventLog(now func() time.Time) *eventLog {
	return &eventLog{now: now, last: make(map[string]time.Time)}
}

func (l *eventLog) add(level, kind, message string) {
	if len(message) > maxEventBytes {
		message = message[:maxEventBytes]
	}
	message = strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\t' || r == 0x7f {
			return ' '
		}
		return r
	}, message)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, Event{At: l.now(), Level: level, Kind: kind, Message: message})
	if len(l.events) > maxEvents {
		l.events = slices.Clone(l.events[len(l.events)-maxEvents:])
	}
}

// addLimited 对同一分类 key 在限频窗口内只记录一次，返回是否写入。
// key 必须是固定分类（如 "nocert"、"upstream:"+站点 ID），不得含外部输入；
// 限频表有固定上限，满时淘汰最旧项，从不整表清空。
func (l *eventLog) addLimited(key, level, kind, message string) bool {
	now := l.now()
	l.mu.Lock()
	if t, ok := l.last[key]; ok && now.Sub(t) < limitedLogWindow {
		l.mu.Unlock()
		return false
	}
	if _, exists := l.last[key]; !exists && len(l.last) >= maxLimitKeys {
		oldestKey, oldest := "", now
		for k, t := range l.last {
			if oldestKey == "" || t.Before(oldest) {
				oldestKey, oldest = k, t
			}
		}
		delete(l.last, oldestKey)
	}
	l.last[key] = now
	l.mu.Unlock()
	l.add(level, kind, message)
	return true
}

// safeText 截断外部输入（Host、SNI 等）到 maxUntrustedBytes 并把控制字符替换为 '?'，防日志注入。
func safeText(s string) string {
	if len(s) > maxUntrustedBytes {
		s = s[:maxUntrustedBytes]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == utf8.RuneError {
			return '?'
		}
		return r
	}, s)
}

func (l *eventLog) list() []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]Event{}, l.events...)
}
