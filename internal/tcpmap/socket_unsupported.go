//go:build !linux && !windows

package tcpmap

import (
	"errors"
	"syscall"
)

var sharedListenControl = sharedDialControl

func sharedDialControl(string, string, syscall.RawConn) error {
	return errors.New("TCP mapping requires shared-port sockets on Linux or Windows")
}
