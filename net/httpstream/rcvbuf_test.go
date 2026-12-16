//go:build unix

package httpstream

import (
	"syscall"
)

// smallReceiveBuffer is a Dialer.Control that gives the socket the smallest
// receive buffer, before it connects.
func smallReceiveBuffer(_, _ string, rc syscall.RawConn) error {
	return rc.Control(func(fd uintptr) {
		_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4<<10)
	})
}
