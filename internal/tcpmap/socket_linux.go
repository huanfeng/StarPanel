package tcpmap

import (
	"os"
	"runtime"
	"syscall"
)

var sharedListenControl = sharedDialControl

func sharedDialControl(_, _ string, conn syscall.RawConn) error {
	// Linux uses a different SO_REUSEPORT value on MIPS.
	reusePort := 15
	switch runtime.GOARCH {
	case "mips", "mipsle", "mips64", "mips64le":
		reusePort = 0x200
	}
	var settingErr error
	err := conn.Control(func(fd uintptr) {
		settingErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
		if settingErr == nil {
			settingErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, reusePort, 1)
		}
	})
	if err != nil {
		return err
	}
	return os.NewSyscallError("setsockopt", settingErr)
}
