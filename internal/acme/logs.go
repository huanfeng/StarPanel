package acme

import (
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	maxEvents     = 300
	maxEventBytes = 1024
)

// Event 是一条运行日志。
type Event struct {
	At      time.Time `json:"at"`
	Level   string    `json:"level"`
	Kind    string    `json:"kind"`
	Message string    `json:"message"`
}

type eventLog struct {
	now    func() time.Time
	mu     sync.Mutex
	events []Event
}

func newEventLog(now func() time.Time) *eventLog { return &eventLog{now: now} }

func (l *eventLog) add(level, kind, message string) {
	if len(message) > maxEventBytes {
		message = strings.ToValidUTF8(message[:maxEventBytes], "")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, Event{At: l.now(), Level: level, Kind: kind, Message: message})
	if len(l.events) > maxEvents {
		l.events = slices.Clone(l.events[len(l.events)-maxEvents:])
	}
}

func (l *eventLog) list() []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]Event{}, l.events...)
}
