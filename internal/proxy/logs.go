package proxy

import (
	"slices"
	"sync"
	"time"
)

const (
	maxEvents        = 300
	maxEventBytes    = 1024
	limitedLogWindow = 30 * time.Second
	maxLimitKeys     = 512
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
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, Event{At: l.now(), Level: level, Kind: kind, Message: message})
	if len(l.events) > maxEvents {
		l.events = slices.Clone(l.events[len(l.events)-maxEvents:])
	}
}

// addLimited 对同一 key 在限频窗口内只记录一次，返回是否写入。
func (l *eventLog) addLimited(key, level, kind, message string) bool {
	now := l.now()
	l.mu.Lock()
	if t, ok := l.last[key]; ok && now.Sub(t) < limitedLogWindow {
		l.mu.Unlock()
		return false
	}
	if len(l.last) >= maxLimitKeys {
		for k, t := range l.last {
			if now.Sub(t) >= limitedLogWindow {
				delete(l.last, k)
			}
		}
		if len(l.last) >= maxLimitKeys {
			l.last = make(map[string]time.Time)
		}
	}
	l.last[key] = now
	l.mu.Unlock()
	l.add(level, kind, message)
	return true
}

func (l *eventLog) list() []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]Event{}, l.events...)
}
