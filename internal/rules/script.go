package rules

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	// MaxScriptBytes 限制脚本长度；脚本只是几行调用其它工具的命令，不需要更长。
	MaxScriptBytes = 4096
	scriptTimeout  = 60 * time.Second
	scriptOutput   = 1024
)

// scriptState 记录上一次执行脚本时的公网地址，只在地址变化时再次执行。
// 它挂在规则条目上，规则因网络变化重新监听时不会重复执行；程序重启后会执行一次。
type scriptState struct {
	mu   sync.Mutex
	last netip.AddrPort
}

func (s *scriptState) changed(mapped netip.AddrPort) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last == mapped {
		return false
	}
	s.last = mapped
	return true
}

func (s *scriptState) reset() {
	s.mu.Lock()
	s.last = netip.AddrPort{}
	s.mu.Unlock()
}

// scriptCommand 按平台选择 shell：Linux/容器里用 sh（镜像基于 busybox），Windows 用 cmd。
func scriptCommand(ctx context.Context, script string) *exec.Cmd {
	if runtime.GOOS == "windows" {
		return exec.CommandContext(ctx, "cmd", "/C", script)
	}
	return exec.CommandContext(ctx, "sh", "-c", script)
}

// expandScript 只替换地址类占位符：它们只含数字、点和冒号，可以安全地拼进命令；
// 规则名称等自由文本只通过环境变量传入，避免引号破坏命令。
func expandScript(script string, rule Rule, mapped netip.AddrPort) string {
	return strings.NewReplacer(
		"#{ip}", mapped.Addr().String(),
		"#{port}", strconv.Itoa(int(mapped.Port())),
		"#{address}", mapped.String(),
		"#{protocol}", rule.Protocol,
		"#{rule_id}", rule.ID,
	).Replace(script)
}

func runScript(ctx context.Context, rule Rule, mapped netip.AddrPort, local string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, scriptTimeout)
	defer cancel()
	cmd := scriptCommand(ctx, expandScript(rule.Script, rule, mapped))
	cmd.Env = append(os.Environ(),
		"STARPANEL_IP="+mapped.Addr().String(),
		"STARPANEL_PORT="+strconv.Itoa(int(mapped.Port())),
		"STARPANEL_ADDRESS="+mapped.String(),
		"STARPANEL_LOCAL="+local,
		"STARPANEL_PROTOCOL="+rule.Protocol,
		"STARPANEL_RULE_ID="+rule.ID,
		"STARPANEL_RULE_NAME="+rule.Name,
	)
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	cmd.WaitDelay = 2 * time.Second
	err := cmd.Run()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		err = errors.New("执行超过 60 秒，已终止")
	} else if errors.Is(err, exec.ErrNotFound) {
		err = errors.New("找不到 shell，当前运行环境不支持执行脚本")
	}
	return trimOutput(output.String()), err
}

func trimOutput(text string) string {
	text = strings.TrimSpace(text)
	if len(text) <= scriptOutput {
		return text
	}
	cut := scriptOutput
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut] + "…"
}
