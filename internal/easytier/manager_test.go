//go:build linux

package easytier

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const noTunConfig = "[network_identity]\nnetwork_name = 'demo'\nnetwork_secret = 'topsecret'\n[flags]\nno_tun = true\n"

// fakeCore 模拟 easytier-core：支持 --check-config，打印含密钥的配置，按 mode 文件决定是否崩溃。
const fakeCore = `#!/bin/sh
case "$*" in *--check-config*) if grep -q broken "$2"; then echo "bad: $(cat "$2")"; exit 1; fi; exit 0;; esac
echo "############### TOML ###############"; cat "$2"; echo "-----------------------------------"
echo "2026-01-01T00:00:00Z  INFO CORE: secret is topsecret key=$NAT_TRAVERSE_KEY"
echo "    detail topsecret"
[ -f "$(dirname "$0")/crash" ] && exit 3
trap 'exit 0' TERM
while :; do sleep 0.05; done
`

func openTest(t *testing.T, core string) *Manager {
	t.Helper()
	dir := t.TempDir()
	m, err := Open(context.Background(), Options{Path: filepath.Join(dir, "et.json"), Dir: filepath.Join(dir, "et")})
	if err != nil {
		t.Fatal(err)
	}
	if core != "" {
		if err := os.MkdirAll(m.binDir(), 0o700); err != nil {
			t.Fatal(err)
		}
		for name, body := range map[string]string{coreName: core, cliName: "#!/bin/sh\necho '[]'\n"} {
			if err := os.WriteFile(filepath.Join(m.binDir(), name), []byte(body), 0o700); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Cleanup(m.Close)
	return m
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatal("超时: " + what)
}

func TestProfileLifecycle(t *testing.T) {
	m := openTest(t, "")
	ctx := context.Background()
	v, err := m.Create(ctx, "  办公室 ", noTunConfig)
	if err != nil || v.Name != "办公室" || !v.SecretSet || v.Summary.NetworkSecret != "" {
		t.Fatalf("view = %+v, err = %v", v, err)
	}
	if _, err := m.SetEnabled(v.ID, true); err == nil || !strings.Contains(err.Error(), "安装") {
		t.Fatalf("未安装时不应能启用: %v", err)
	}
	updated, err := m.Update(ctx, v.ID, v.Rev, "办公室", noTunConfig+"mtu = 1300\n")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Update(ctx, v.ID, v.Rev, "办公室", noTunConfig); !errors.Is(err, ErrConflict) {
		t.Fatalf("旧版本保存应当冲突: %v", err)
	}
	for i := range maxHistory + 3 {
		if updated, err = m.Update(ctx, v.ID, updated.Rev, "办公室", noTunConfig+strings.Repeat("\n", i+2)); err != nil {
			t.Fatal(err)
		}
	}
	masked, err := m.Source(v.ID, false)
	if err != nil || len(masked.History) != maxHistory {
		t.Fatalf("history = %d, err = %v", len(masked.History), err)
	}
	if data, _ := json.Marshal(masked); bytes.Contains(data, []byte("topsecret")) {
		t.Fatal("默认查看不应包含密钥")
	}
	if full, err := m.Source(v.ID, true); err != nil || full.Form.NetworkSecret != "topsecret" || strings.Contains(full.History[0].TOML, secretMask) {
		t.Fatalf("显式查看应返回原文: %v", err)
	}
	info, err := os.Stat(m.opts.Path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("配置文件权限 = %v, %v", info.Mode(), err)
	}
	again, err := Open(ctx, m.opts)
	if err != nil || len(again.List()) != 1 {
		t.Fatalf("重新打开: %v", err)
	}
	again.Close()
	if err := m.Delete(v.ID); err != nil || len(m.List()) != 0 {
		t.Fatalf("删除: %v", err)
	}
}

func TestRunHidesSecretsAndStops(t *testing.T) {
	t.Setenv("NAT_TRAVERSE_KEY", "panel-private-key")
	m := openTest(t, fakeCore)
	ctx := context.Background()
	if _, err := m.Create(ctx, "x", strings.Replace(noTunConfig, "demo", "broken", 1)); err == nil || strings.Contains(err.Error(), "topsecret") {
		t.Fatalf("官方校验失败应拒绝且不泄露密钥: %v", err)
	}
	v, err := m.Create(ctx, "a", noTunConfig)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.SetEnabled(v.ID, true); err != nil {
		t.Fatal(err)
	}
	var logs string
	waitFor(t, "日志", func() bool {
		events, _ := m.Logs(ctx, v.ID)
		data, _ := json.Marshal(events)
		logs = string(data)
		return strings.Contains(logs, "detail")
	})
	if strings.Contains(logs, "topsecret") || strings.Contains(logs, "panel-private-key") || strings.Contains(logs, "network_name") {
		t.Fatalf("日志泄露了配置或密钥: %s", logs)
	}
	if events, _ := m.Logs(ctx, v.ID); len(events) != 2 {
		t.Fatalf("续行应并入上一条: %s", logs)
	}
	started := time.Now()
	if view, err := m.SetEnabled(v.ID, false); err != nil || view.Run.State != StateStopped || time.Since(started) > 5*time.Second {
		t.Fatalf("停止: %+v, %v", view.Run, err)
	}
}

func TestCrashBacksOffAndRestarts(t *testing.T) {
	m := openTest(t, fakeCore)
	crash := filepath.Join(m.binDir(), "crash")
	if err := os.WriteFile(crash, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	v, err := m.Create(context.Background(), "a", noTunConfig)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.SetEnabled(v.ID, true); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "进入等待重启", func() bool { r := m.List()[0].Run; return r.State == StateBackoff && strings.Contains(r.Error, "3") })
	if err := os.Remove(crash); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "重启", func() bool { r := m.List()[0].Run; return r.State == StateStarting && r.Restarts >= 1 })
}

func TestTunRequiresPermission(t *testing.T) {
	if tunAvailable() == nil {
		t.Skip("当前环境可以创建虚拟网卡")
	}
	m := openTest(t, fakeCore)
	v, err := m.Create(context.Background(), "a", strings.Replace(noTunConfig, "no_tun = true", "", 1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.SetEnabled(v.ID, true); err == nil || !strings.Contains(err.Error(), "免虚拟网卡") {
		t.Fatalf("err = %v", err)
	}
}

func TestInstallVerifiesArchive(t *testing.T) {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, name := range []string{coreName, cliName, "../../escape"} {
		f, _ := w.Create("pkg/" + name)
		_, _ = f.Write([]byte("#!/bin/sh\n"))
	}
	w.Close()
	sum := sha256.Sum256(buf.Bytes())
	good := asset{name: "a.zip", sha256: hex.EncodeToString(sum[:])}
	parent := t.TempDir()
	dir := filepath.Join(parent, "bin", Version)
	if err := install(dir, asset{name: "a.zip", sha256: strings.Repeat("0", 64)}, bytes.NewReader(buf.Bytes())); err == nil {
		t.Fatal("校验不符应当拒绝")
	}
	if entries, _ := os.ReadDir(filepath.Join(parent, "bin")); len(entries) != 0 {
		t.Fatalf("失败后不应留下文件: %v", entries)
	}
	if err := install(dir, good, bytes.NewReader(buf.Bytes())); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 2 {
		t.Fatalf("应只解压两个程序: %v", entries)
	}
}

func TestDownloadFailureIsReported(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	dir := t.TempDir()
	m, err := Open(context.Background(), Options{Path: filepath.Join(dir, "et.json"), Dir: filepath.Join(dir, "et"), Transport: func(id string) (http.RoundTripper, error) {
		if id != "" && id != "known" {
			return nil, errors.New("代理不存在")
		}
		return server.Client().Transport, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if err := m.SetDownload("http://insecure.example.com", ""); err == nil {
		t.Fatal("镜像必须是 https")
	}
	if err := m.SetDownload("", "deleted"); err == nil {
		t.Fatal("不存在的代理应当拒绝")
	}
	if err := m.SetDownload(server.URL+"/", "known"); err != nil {
		t.Fatal(err)
	}
	if err := m.Install(); err != nil {
		t.Skip(err) // 架构不受支持
	}
	waitFor(t, "下载失败", func() bool { return !m.Program().Installing })
	if p := m.Program(); p.Installed || p.Proxy != "known" || !strings.Contains(p.Error, "404") {
		t.Fatalf("program = %+v", p)
	}
}

// TestRealEasyTier 用官方安装包让两个节点真实组网；设置 EASYTIER_TEST_ZIP 时运行。
func TestRealEasyTier(t *testing.T) {
	path := os.Getenv("EASYTIER_TEST_ZIP")
	if path == "" {
		t.Skip("未设置 EASYTIER_TEST_ZIP")
	}
	host := os.Getenv("EASYTIER_TEST_HOST") // 本机非回环 IPv4：EasyTier 不连接回环地址
	archive, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	m := openTest(t, "")
	ctx := context.Background()
	node := func(name, ip string, listen, peers []string) View {
		text, err := ApplyForm("", Form{Hostname: name, NetworkName: "sp-test", NetworkSecret: "topsecret", IPv4: ip, Listeners: listen, Peers: peers, NoTun: true, PrivateMode: true})
		if err != nil {
			t.Fatal(err)
		}
		v, err := m.Create(ctx, name, text)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if err := m.Upload(bytes.NewReader(archive)); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Create(ctx, "bad", noTunConfig+"mtu = 'x'\n"); err == nil {
		t.Fatal("官方校验应拒绝错误类型")
	} else if !strings.Contains(err.Error(), "expected u32") || strings.Contains(err.Error(), "PANIC") {
		t.Fatalf("应显示可读的原因: %v", err)
	}
	a := node("node-a", "10.99.0.1/24", []string{"tcp://" + host + ":21110"}, nil)
	b := node("node-b", "10.99.0.2/24", nil, []string{"tcp://" + host + ":21110"})
	for _, v := range []View{a, b} {
		if _, err := m.SetEnabled(v.ID, true); err != nil {
			t.Fatal(err)
		}
	}
	waitFor(t, "两个节点互联", func() bool {
		s, err := m.Status(ctx, b.ID)
		return err == nil && strings.Contains(string(s.Peers), "node-a")
	})
	events, _ := m.Logs(ctx, b.ID)
	data, _ := json.Marshal(events)
	if strings.Contains(string(data), "topsecret") {
		t.Fatal("日志泄露密钥")
	}
}
