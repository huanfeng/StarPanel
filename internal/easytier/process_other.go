//go:build !linux

package easytier

import (
	"errors"
	"net"
	"os"
	"os/exec"
)

func terminate(p *os.Process) error { return p.Kill() }

func setDeathSignal(*exec.Cmd) {}

func tunAvailable() error { return errors.New("仅支持 Linux") }

func peerUID(net.Conn) (int, error) { return 0, errors.New("仅支持 Linux") }
