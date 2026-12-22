package easytier

import (
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
)

const capNetAdmin = 12

func terminate(p *os.Process) error { return p.Signal(syscall.SIGTERM) }

// setDeathSignal 让 StarPanel 意外退出时子进程一并结束，不会留下无人管理的节点。
func setDeathSignal(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
}

// tunAvailable 检查能否创建虚拟网卡：需要 /dev/net/tun 和有效的 NET_ADMIN 权限。
func tunAvailable() error {
	f, err := os.OpenFile("/dev/net/tun", os.O_RDWR, 0)
	if err != nil {
		return errors.New("无法打开 /dev/net/tun：宿主机未提供该设备，或没有映射给 StarPanel")
	}
	f.Close()
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return err
	}
	for line := range strings.Lines(string(status)) {
		if value, ok := strings.CutPrefix(line, "CapEff:"); ok {
			caps, err := strconv.ParseUint(strings.TrimSpace(value), 16, 64)
			if err == nil && caps&(1<<capNetAdmin) != 0 {
				return nil
			}
		}
	}
	return errors.New("StarPanel 没有 NET_ADMIN 权限，不能创建虚拟网卡")
}
