//go:build !linux

package easytier

import (
	"errors"
	"os"
	"os/exec"
)

func terminate(p *os.Process) error { return p.Kill() }

func setDeathSignal(*exec.Cmd) {}

func tunAvailable() error { return errors.New("仅支持 Linux") }
