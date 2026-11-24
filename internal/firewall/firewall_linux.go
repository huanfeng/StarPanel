package firewall

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

const lockDirectory = "/var/run/nat-traverse-firewall"

func platformOps() (operations, error) {
	path, err := exec.LookPath("iptables")
	if err != nil {
		return operations{}, fmt.Errorf("automatic firewall setup requires iptables: %w", err)
	}
	return operations{
		run: func(ctx context.Context, args ...string) (string, error) {
			out, err := exec.CommandContext(ctx, path, args...).Output()
			var exit *exec.ExitError
			if errors.As(err, &exit) && len(exit.Stderr) != 0 {
				err = fmt.Errorf("%w: %s", err, strings.TrimSpace(string(exit.Stderr)))
			}
			return string(out), err
		},
		lock: lockRule,
	}, nil
}

func lockRule(id string) (func(), error) {
	if err := os.Mkdir(lockDirectory, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("create firewall lock directory: %w", err)
	}
	var stat syscall.Stat_t
	if err := syscall.Lstat(lockDirectory, &stat); err != nil {
		return nil, fmt.Errorf("inspect firewall lock directory: %w", err)
	}
	uid := uint32(os.Geteuid())
	if stat.Mode&syscall.S_IFMT != syscall.S_IFDIR || stat.Uid != uid || stat.Mode&0o077 != 0 {
		return nil, errors.New("firewall lock directory must be private and owned by the effective user")
	}

	path := filepath.Join(lockDirectory, id+".lock")
	fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open firewall rule lock: %w", err)
	}
	if err := syscall.Fstat(fd, &stat); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("inspect firewall rule lock: %w", err)
	}
	if stat.Mode&syscall.S_IFMT != syscall.S_IFREG || stat.Uid != uid || stat.Mode&0o077 != 0 {
		syscall.Close(fd)
		return nil, errors.New("firewall rule lock must be a private regular file")
	}
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("acquire firewall rule lock: %w", err)
	}
	return func() { syscall.Close(fd) }, nil
}
