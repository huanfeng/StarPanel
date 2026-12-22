//go:build linux

package easytier

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var tunConfig = strings.Replace(noTunConfig, "no_tun = true", "", 1)

type testAgent struct {
	*Agent
	server *http.Server
}

func startAgent(t *testing.T, socket, dir string) testAgent {
	t.Helper()
	hash := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	a, err := newAgent(context.Background(), dir, t.TempDir(), map[string]string{coreName: hash(fakeCore), cliName: hash("#!/bin/sh\necho '[]'\n")})
	if err != nil {
		t.Fatal(err)
	}
	a.tun = func() error { return nil }
	_ = os.Remove(socket)
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	s := &http.Server{Handler: a.handler()}
	go s.Serve(peerListener{l, []int{os.Getuid()}})
	t.Cleanup(func() { s.Close(); a.close() })
	return testAgent{a, s}
}

func openRemoteTest(t *testing.T, ctx context.Context, socket string) *Manager {
	t.Helper()
	if tunAvailable() == nil {
		t.Skip("当前环境可以直接创建虚拟网卡")
	}
	base := openTest(t, fakeCore) // 只借用它准备好的程序目录
	base.opts.AgentSocket = socket
	m, err := Open(ctx, base.opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	return m
}

func TestAgentRunsAndRecovers(t *testing.T) {
	socket, dir := filepath.Join(t.TempDir(), "a.sock"), t.TempDir()
	ctx := context.Background()
	m := openRemoteTest(t, ctx, socket)
	v, err := m.Create(ctx, "a", tunConfig)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.SetEnabled(v.ID, true); err == nil || !strings.Contains(err.Error(), "starpanel-net") {
		t.Fatalf("容器未运行时应说明原因: %v", err)
	}
	a := startAgent(t, socket, dir)
	if _, err := m.SetEnabled(v.ID, true); err != nil {
		t.Fatal(err)
	}
	var logs []Event
	waitFor(t, "日志", func() bool { logs, _ = m.Logs(ctx, v.ID); return len(logs) >= 2 })
	if data, _ := json.Marshal(logs); strings.Contains(string(data), "topsecret") {
		t.Fatalf("日志泄露密钥: %s", data)
	}
	old := a.proc(v.ID)
	if v, err = m.Update(ctx, v.ID, m.List()[0].Rev, "改名", tunConfig); err != nil {
		t.Fatal(err)
	}
	if a.proc(v.ID) != old {
		t.Fatal("只改名称不应重启")
	}
	if v, err = m.Update(ctx, v.ID, v.Rev, "改名", tunConfig+"mtu = 1300\n"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "新配置生效", func() bool { p := a.proc(v.ID); return p != nil && p != old })

	// starpanel-net 重启后应自动重新下发
	a.server.Close()
	a.close()
	waitFor(t, "显示等待", func() bool { return m.List()[0].Run.State == StateBackoff })
	a = startAgent(t, socket, dir)
	waitFor(t, "重新下发", func() bool { return a.proc(v.ID) != nil })
	if _, err := m.SetEnabled(v.ID, false); err != nil || a.proc(v.ID) != nil {
		t.Fatalf("停止后不应继续运行: %v", err)
	}
}

func TestAgentKeepsRunningOnlyWhenPanelExits(t *testing.T) {
	for name, exit := range map[string]bool{"面板退出": true, "关闭功能": false} {
		t.Run(name, func(t *testing.T) {
			socket := filepath.Join(t.TempDir(), "a.sock")
			a := startAgent(t, socket, t.TempDir())
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			m := openRemoteTest(t, ctx, socket)
			v, err := m.Create(ctx, "a", tunConfig)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := m.SetEnabled(v.ID, true); err != nil {
				t.Fatal(err)
			}
			waitFor(t, "运行", func() bool { return a.proc(v.ID) != nil })
			proc := a.proc(v.ID)
			if exit {
				cancel()
			}
			m.Close()
			if running := a.proc(v.ID) != nil; running != exit {
				t.Fatalf("running = %v", running)
			}
			if !exit {
				return
			}
			again, err := Open(context.Background(), m.opts)
			if err != nil {
				t.Fatal(err)
			}
			defer again.Close()
			waitFor(t, "重新接管", func() bool { events, _ := again.Logs(context.Background(), v.ID); return len(events) > 0 })
			if a.proc(v.ID) != proc {
				t.Fatal("面板重启不应中断组网")
			}
		})
	}
}

func TestAgentRejectsUntrustedInput(t *testing.T) {
	a := startAgent(t, filepath.Join(t.TempDir(), "a.sock"), t.TempDir())
	id := strings.Repeat("a", 24)
	if err := a.putProgram(coreName, strings.NewReader("#!/bin/sh\nid\n")); err == nil {
		t.Fatal("哈希不符的程序应当拒绝")
	}
	if err := a.putProgram("../x", strings.NewReader(fakeCore)); err == nil {
		t.Fatal("未知程序名应当拒绝")
	}
	if err := a.apply([]agentNetworkSpec{{ID: id, TOML: tunConfig}}); err == nil {
		t.Fatal("没有程序时不应运行")
	}
	for name, body := range map[string]string{coreName: fakeCore, cliName: "#!/bin/sh\necho '[]'\n"} {
		if err := a.putProgram(name, strings.NewReader(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.apply([]agentNetworkSpec{{ID: "../../etc/x", TOML: tunConfig}}); err == nil {
		t.Fatal("ID 含路径应当拒绝")
	}
	if err := a.apply([]agentNetworkSpec{{ID: id, TOML: "[file_logger]\ndir = '/'\n" + tunConfig}}); err != nil {
		t.Fatal(err)
	}
	if run := a.state().Networks[id].Run; run.State != StateError || !strings.Contains(run.Error, "file_logger") {
		t.Fatalf("run = %+v", run)
	}
	// 程序被替换后，下次启动必须发现
	if err := os.WriteFile(filepath.Join(a.binDir(), coreName), []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := a.apply([]agentNetworkSpec{{ID: id, TOML: tunConfig}}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "拒绝启动", func() bool { return strings.Contains(a.state().Networks[id].Run.Error, "校验失败") })
}

func TestAgentChecksPeerUser(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "a.sock")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go http.Serve(peerListener{l, []int{os.Getuid() + 1}}, http.NotFoundHandler())
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := newAgentClient(socket).do(ctx, "GET", "/state", nil, nil); err == nil || strings.Contains(err.Error(), "404") {
		t.Fatalf("其他用户的连接应被断开: %v", err)
	}
}
