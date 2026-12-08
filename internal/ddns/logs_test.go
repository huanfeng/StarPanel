package ddns

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newTestLogs(t *testing.T) (*taskLogs, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ddns.json")
	logs := openTaskLogs(path, nil, time.Now)
	logs.add("t1")
	return logs, path
}

func TestLogsRedactAndCap(t *testing.T) {
	logs, _ := newTestLogs(t)
	logs.append("t1", "error", "error", "auth failed with super-secret-token and Bearer super-secret-token", []string{"super-secret-token"})
	events, err := logs.list("t1")
	if err != nil || len(events) != 1 || strings.Contains(events[0].Message, "super-secret-token") {
		t.Fatalf("not redacted: %v %v", events, err)
	}
	for i := range 2*maxTaskEvents + 10 {
		logs.append("t1", "info", "check", strings.Repeat("x", i%7+1), nil)
	}
	events, _ = logs.list("t1")
	if len(events) != maxTaskEvents {
		t.Fatalf("got %d events, want %d", len(events), maxTaskEvents)
	}
	logs.append("t1", "info", "check", strings.Repeat("好", 2000), nil)
	events, _ = logs.list("t1")
	if last := events[len(events)-1].Message; len(last) > maxEventBytes {
		t.Fatalf("message %d bytes", len(last))
	}
	if _, err := logs.list("missing"); err != ErrNotFound {
		t.Fatalf("got %v", err)
	}
}

func TestLogsPersistAndDedupeUnchanged(t *testing.T) {
	logs, path := newTestLogs(t)
	for range 3 {
		logs.append("t1", "info", "unchanged", "IP 未变化，无需更新", nil)
	}
	logs.append("t1", "info", "updated", "done", nil)
	events, _ := logs.list("t1")
	if len(events) != 2 {
		t.Fatalf("unchanged not deduplicated: %v", events)
	}
	reopened := openTaskLogs(path, []Task{{ID: "t1"}}, time.Now)
	again, err := reopened.list("t1")
	if err != nil || len(again) != 2 || again[1].Message != "done" {
		t.Fatalf("reload: %v %v", again, err)
	}
	reopened.remove("t1")
	if _, err := os.Stat(reopened.path("t1")); !os.IsNotExist(err) {
		t.Fatal("log file not removed")
	}
}
