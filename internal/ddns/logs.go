package ddns

import (
	"bufio"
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
	maxTaskEvents = 300
	maxEventBytes = 1024
)

type Event struct {
	At      time.Time `json:"at"`
	Level   string    `json:"level"`
	Kind    string    `json:"kind"`
	Message string    `json:"message"`
}

type taskLog struct {
	events      []Event
	dirty       bool
	written     int
	writeFailed bool
}

type taskLogs struct {
	dir   string
	now   func() time.Time
	mu    sync.Mutex
	tasks map[string]*taskLog
}

func openTaskLogs(path string, tasks []Task, now func() time.Time) *taskLogs {
	store := &taskLogs{dir: path + ".logs", now: now, tasks: make(map[string]*taskLog, len(tasks))}
	for _, task := range tasks {
		file, err := os.Open(store.path(task.ID))
		if errors.Is(err, os.ErrNotExist) {
			store.add(task.ID)
			continue
		}
		entry := &taskLog{}
		if err != nil {
			log.Printf("DDNS %s: read log: %v", task.ID, err)
			entry.dirty = true
		} else {
			// 中断写入可能留下不完整的最后一行。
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
		if len(entry.events) > maxTaskEvents {
			entry.events = slices.Clone(recentEvents(entry.events))
		}
		store.tasks[task.ID] = entry
	}
	return store
}

func (l *taskLogs) path(id string) string {
	return filepath.Join(l.dir, id+".jsonl")
}

func (l *taskLogs) add(id string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.tasks[id] = &taskLog{}
}

func (l *taskLogs) remove(id string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.tasks, id)
	if err := os.Remove(l.path(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("DDNS %s: remove log: %v", id, err)
	}
}

func (l *taskLogs) list(id string) ([]Event, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	entry := l.tasks[id]
	if entry == nil {
		return nil, ErrNotFound
	}
	return append([]Event{}, recentEvents(entry.events)...), nil
}

func recentEvents(events []Event) []Event {
	return events[max(0, len(events)-maxTaskEvents):]
}

// redact 将日志文本中出现的所有密文替换为 ***。
func redact(message string, secrets []string) string {
	// 先替换较长的密文，避免短密文是长密文子串时留下残片。
	sorted := slices.Clone(secrets)
	slices.SortFunc(sorted, func(a, b string) int { return len(b) - len(a) })
	for _, secret := range sorted {
		if len(secret) >= 4 {
			message = strings.ReplaceAll(message, secret, "***")
		}
	}
	return message
}

func (l *taskLogs) append(id, level, kind, message string, secrets []string) {
	message = strings.TrimSpace(redact(message, secrets))
	l.mu.Lock()
	defer l.mu.Unlock()
	entry := l.tasks[id]
	if entry == nil {
		return
	}
	if len(message) > maxEventBytes {
		end := maxEventBytes - len("…")
		for !utf8.RuneStart(message[end]) {
			end--
		}
		message = message[:end] + "…"
	}
	if kind == "unchanged" && len(entry.events) > 0 {
		// 连续相同的“无变化”不重复记录。
		if last := entry.events[len(entry.events)-1]; last.Kind == kind && last.Message == message {
			return
		}
	}
	event := Event{At: l.now().UTC(), Level: level, Kind: kind, Message: message}
	entry.events = append(recentEvents(entry.events), event)
	path := l.path(id)
	err := os.MkdirAll(l.dir, 0700)
	if err == nil {
		if entry.dirty || entry.written >= 2*maxTaskEvents {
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
		log.Printf("DDNS %s: save log: %v", id, err)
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
