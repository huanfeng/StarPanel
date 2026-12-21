package rules

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	maxRuleEvents = 300
	maxEventBytes = 1024
)

type Event struct {
	At      time.Time `json:"at"`
	Level   string    `json:"level"`
	Kind    string    `json:"kind"`
	Message string    `json:"message"`
}

type ruleLog struct {
	events      []Event
	dirty       bool
	written     int
	writeFailed bool
}

type ruleLogs struct {
	dir   string
	mu    sync.Mutex
	rules map[string]*ruleLog
}

func openRuleLogs(path string, rules []Rule) *ruleLogs {
	store := &ruleLogs{dir: path + ".logs", rules: make(map[string]*ruleLog, len(rules))}
	for _, rule := range rules {
		file, err := os.Open(store.path(rule.ID))
		if errors.Is(err, os.ErrNotExist) {
			store.add(rule.ID)
			continue
		}
		entry := &ruleLog{}
		if err != nil {
			log.Printf("Rule %s: read diagnostic log: %v", rule.ID, err)
			entry.dirty = true
		} else {
			// A partial final line may have been left by an interrupted write.
			scanner := bufio.NewScanner(io.LimitReader(file, 4<<20))
			for scanner.Scan() {
				entry.written++
				var event Event
				if err := json.Unmarshal(scanner.Bytes(), &event); err != nil || event.At.IsZero() {
					entry.dirty = true
					continue
				}
				entry.events = append(entry.events, event)
			}
			if scanner.Err() != nil {
				entry.dirty = true
			}
			_ = file.Close()
		}
		if len(entry.events) > maxRuleEvents {
			entry.events = slices.Clone(recentEvents(entry.events))
		}
		store.rules[rule.ID] = entry
	}
	return store
}

func (l *ruleLogs) path(id string) string {
	return filepath.Join(l.dir, id+".jsonl")
}

func (l *ruleLogs) add(id string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rules[id] = &ruleLog{}
}

func (l *ruleLogs) remove(id string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.rules, id)
	if err := os.Remove(l.path(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("Rule %s: remove diagnostic log: %v", id, err)
	}
}

func (l *ruleLogs) list(id string) ([]Event, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	entry := l.rules[id]
	if entry == nil {
		return nil, ErrNotFound
	}
	return append([]Event{}, recentEvents(entry.events)...), nil
}

func recentEvents(events []Event) []Event {
	return events[max(0, len(events)-maxRuleEvents):]
}

func (l *ruleLogs) append(id, level, kind, message string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	entry := l.rules[id]
	if entry == nil {
		return
	}
	message = strings.TrimSpace(message)
	if len(message) > maxEventBytes {
		end := maxEventBytes - len("…")
		for !utf8.RuneStart(message[end]) {
			end--
		}
		message = message[:end] + "…"
	}
	event := Event{At: time.Now().UTC(), Level: level, Kind: kind, Message: message}
	if kind == "forwarding" {
		for _, previous := range slices.Backward(entry.events) {
			if event.At.Sub(previous.At) >= time.Minute {
				break
			}
			if previous.Kind == kind && previous.Message == message {
				return
			}
		}
	}
	entry.events = append(recentEvents(entry.events), event)
	path := l.path(id)
	err := os.MkdirAll(l.dir, 0700)
	if err == nil {
		if entry.dirty || entry.written >= 2*maxRuleEvents {
			err = rewriteLog(path, recentEvents(entry.events))
			if err == nil {
				entry.written = len(recentEvents(entry.events))
			}
		} else {
			err = appendLog(path, event)
			if err == nil {
				entry.written++
			}
		}
	}
	entry.dirty = err != nil
	if err != nil && !entry.writeFailed {
		log.Printf("Rule %s: save diagnostic log: %v", id, err)
	}
	entry.writeFailed = err != nil
}

func appendLog(path string, event Event) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	err = json.NewEncoder(file).Encode(event)
	return errors.Join(err, file.Close())
}

func rewriteLog(path string, events []Event) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".events-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	writer := bufio.NewWriter(tmp)
	encoder := json.NewEncoder(writer)
	for _, event := range events {
		if err := encoder.Encode(event); err != nil {
			return err
		}
	}
	if err := writer.Flush(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func (m *Manager) Logs(id string) ([]Event, error) {
	return m.logs.list(id)
}

func (m *Manager) record(ctx context.Context, e *entry, level, kind, message string) {
	if ctx.Err() == nil {
		m.logs.append(e.rule().ID, level, kind, message)
	}
}
