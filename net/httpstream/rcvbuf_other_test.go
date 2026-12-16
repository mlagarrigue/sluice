//go:build !unix

package httpstream

import "syscall"

// smallReceiveBuffer does nothing where the socket option is not portable:
// the tests that use it are then less severe, not different.
func smallReceiveBuffer(_, _ string, _ syscall.RawConn) error { return nil }
