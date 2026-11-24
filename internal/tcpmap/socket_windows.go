package tcpmap

import (
	"os"
	"syscall"
)

var sharedListenControl = sharedDialControl

func sharedDialControl(_, _ string, conn syscall.RawConn) error {
	var settingErr error
	err := conn.Control(func(fd uintptr) {
		settingErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
	})
	if err != nil {
		return err
	}
	return os.NewSyscallError("setsockopt", settingErr)
}
