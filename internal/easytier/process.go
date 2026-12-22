package easytier

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	coreName = "easytier-core"
	cliName  = "easytier-cli"

	maxLogLines   = 300
	maxLogLine    = 1000
	stopTimeout   = 10 * time.Second
	maxBackoff    = time.Minute
	stableRunTime = 5 * time.Minute
)

// 运行状态。
const (
	StateStopped  = "stopped"
	StateStarting = "starting"
	StateRunning  = "running"
	StateBackoff  = "backoff" // 异常退出，等待重启
	StateError    = "error"   // 条件不满足，不会自动重试
)

// RunStatus 是一份配置的进程状态。
type RunStatus struct {
	State    string    `json:"state"`
	Error    string    `json:"error,omitempty"`
	Since    time.Time `json:"since,omitzero"`
	Restarts int       `json:"restarts"`
}

// Event 与其他功能的日志格式一致，供前端日志组件使用。
type Event struct {
	At      time.Time `json:"at"`
	Level   string    `json:"level"`
	Kind    string    `json:"kind"`
	Message string    `json:"message"`
}

// process 托管一个 easytier-core 子进程：异常退出按退避时间重启，日志保存在内存环形缓冲中。
type process struct {
	binDir  string
	config  string
	secrets []string
	verify  func() error // 每次启动前检查程序，可为 nil
	cancel  context.CancelFunc
	done    chan struct{}

	mu     sync.Mutex
	status RunStatus
	rpc    string
	logs   []Event
}

// failedProcess 表示因条件不满足而没有启动的配置。
func failedProcess(err error) *process {
	p := &process{cancel: func() {}, done: make(chan struct{}), status: RunStatus{State: StateError, Error: err.Error(), Since: time.Now()}}
	close(p.done)
	return p
}

func startProcess(ctx context.Context, binDir, config string, secrets []string, verify func() error) *process {
	ctx, cancel := context.WithCancel(ctx)
	p := &process{binDir: binDir, config: config, secrets: secrets, verify: verify, cancel: cancel, done: make(chan struct{}),
		status: RunStatus{State: StateStarting, Since: time.Now()}}
	go p.supervise(ctx)
	return p
}

func (p *process) stop() {
	p.cancel()
	<-p.done
}

func (p *process) snapshot() (RunStatus, string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.status, p.rpc
}

func (p *process) events(context.Context) ([]Event, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]Event{}, p.logs...), nil
}

func (p *process) setState(state, message string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.status.State, p.status.Error, p.status.Since = state, message, time.Now()
}

func (p *process) log(level, kind, message string) {
	for _, s := range p.secrets {
		message = strings.ReplaceAll(message, s, secretMask)
	}
	if len(message) > maxLogLine {
		message = strings.ToValidUTF8(message[:maxLogLine], "") + "…"
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.logs) >= maxLogLines {
		p.logs = append(p.logs[:0], p.logs[len(p.logs)-maxLogLines+1:]...)
	}
	p.logs = append(p.logs, Event{At: time.Now(), Level: level, Kind: kind, Message: message})
}

// extendLast 把没有时间前缀的续行并入上一条 EasyTier 日志；没有可并入的条目时返回 false。
func (p *process) extendLast(line string) bool {
	for _, s := range p.secrets {
		line = strings.ReplaceAll(line, s, secretMask)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.logs) == 0 || p.logs[len(p.logs)-1].Kind != "easytier" {
		return false
	}
	last := &p.logs[len(p.logs)-1]
	if len(last.Message)+len(line) < maxLogLine {
		last.Message += " " + strings.TrimSpace(line)
	}
	return true
}

func (p *process) supervise(ctx context.Context) {
	defer close(p.done)
	// Pdeathsig 按创建子进程的线程生效，因此整个托管期间固定在同一线程上。
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	backoff := time.Second
	for {
		started := time.Now()
		err := p.runOnce(ctx)
		if ctx.Err() != nil {
			p.setState(StateStopped, "")
			p.log("info", "process", "EasyTier 已停止")
			return
		}
		if time.Since(started) >= stableRunTime {
			backoff = time.Second
		}
		message := fmt.Sprintf("EasyTier 异常退出（%v），%s 后重启", err, backoff)
		p.setState(StateBackoff, message)
		p.log("error", "process", message)
		select {
		case <-ctx.Done():
			p.setState(StateStopped, "")
			return
		case <-time.After(backoff):
		}
		p.mu.Lock()
		p.status.Restarts++
		p.mu.Unlock()
		p.setState(StateStarting, "")
		backoff = min(backoff*2, maxBackoff)
	}
}

func (p *process) runOnce(ctx context.Context) error {
	if p.verify != nil {
		if err := p.verify(); err != nil {
			return err
		}
	}
	rpc, err := freeLoopbackPort()
	if err != nil {
		return err
	}
	// 配置文件中的 rpc_portal 不生效，不传参数会监听所有网卡，因此始终用参数限定为本机。
	cmd := exec.CommandContext(ctx, filepath.Join(p.binDir, coreName), "-c", p.config,
		"--rpc-portal", rpc, "--rpc-portal-whitelist", "127.0.0.1/32")
	cmd.Dir = filepath.Dir(p.config)
	cmd.Env = cleanEnv()
	cmd.Cancel = func() error { return terminate(cmd.Process) }
	cmd.WaitDelay = stopTimeout
	setDeathSignal(cmd)
	reader, writer := io.Pipe()
	cmd.Stdout, cmd.Stderr = writer, writer
	logged := make(chan struct{})
	go func() { defer close(logged); p.collect(reader) }()
	defer func() { writer.Close(); <-logged }()
	if err := cmd.Start(); err != nil {
		return err
	}
	p.mu.Lock()
	p.rpc = rpc
	p.mu.Unlock()
	p.log("info", "process", "EasyTier 已启动，进程号 "+fmt.Sprint(cmd.Process.Pid))
	exited := make(chan struct{})
	go p.awaitReady(rpc, exited)
	err = cmd.Wait()
	close(exited)
	p.mu.Lock()
	p.rpc = ""
	p.mu.Unlock()
	if err == nil {
		err = errors.New("退出码 0")
	}
	return err
}

// awaitReady 等管理端口可以连接后标记为运行中。
func (p *process) awaitReady(rpc string, exited <-chan struct{}) {
	for {
		select {
		case <-exited:
			return
		case <-time.After(200 * time.Millisecond):
		}
		conn, err := net.DialTimeout("tcp", rpc, time.Second)
		if err != nil {
			continue
		}
		conn.Close()
		p.mu.Lock()
		if p.rpc == rpc && p.status.State == StateStarting {
			p.status.State, p.status.Since = StateRunning, time.Now()
		}
		p.mu.Unlock()
		return
	}
}

var (
	ansiCode  = regexp.MustCompile(`\x1b\[[0-9;]*m`)
	logPrefix = regexp.MustCompile(`^\d{4}-\d\d-\d\dT[0-9:.]+Z?\s+(TRACE|DEBUG|INFO|WARN|ERROR)\s+`)
)

func (p *process) collect(r io.Reader) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 4096), 256<<10)
	inConfig := false
	for scanner.Scan() {
		line := strings.TrimRight(ansiCode.ReplaceAllString(scanner.Text(), ""), " \r")
		// 启动时会打印整份配置（含明文密钥），整段跳过。
		if strings.Contains(line, "### TOML ###") {
			inConfig = true
			continue
		}
		if inConfig {
			inConfig = !strings.HasPrefix(line, "-----------")
			continue
		}
		if strings.TrimSpace(line) == "" {
			continue
		}
		level := "info"
		if m := logPrefix.FindStringSubmatch(line); m != nil {
			line = strings.TrimPrefix(line, m[0])
			switch m[1] {
			case "WARN":
				level = "warn"
			case "ERROR":
				level = "error"
			}
			if strings.Contains(line, "connect to peer error") {
				level = "warn"
			}
		} else if p.extendLast(line) {
			continue // 错误详情会分成多行输出，并入所属的那一条
		}
		p.log(level, "easytier", line)
	}
	// 出现超长行时扫描会停止，继续排空管道，避免阻塞子进程。
	_, _ = io.Copy(io.Discard, r)
}

func freeLoopbackPort() (string, error) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	defer l.Close()
	return l.Addr().String(), nil
}

// cleanEnv 只传递必要的环境变量：StarPanel 的密钥不应泄露给子进程，ET_ 变量也不应意外改变配置。
func cleanEnv() []string {
	env := []string{}
	for _, name := range []string{"PATH", "TZ", "LANG"} {
		if value, ok := os.LookupEnv(name); ok {
			env = append(env, name+"="+value)
		}
	}
	return env
}
