package store

import "syscall"

// tcpUserTimeoutOpt is TCP_USER_TIMEOUT, which package syscall lacks.
const tcpUserTimeoutOpt = 0x12

// tcpControl closes a connection whose data stays unacknowledged for
// tcpUserTimeout.
func tcpControl(network, _ string, c syscall.RawConn) error {
	if network == "unix" {
		return nil
	}
	var err error
	if e := c.Control(func(fd uintptr) {
		err = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpUserTimeoutOpt, int(tcpUserTimeout.Milliseconds()))
	}); e != nil {
		return e
	}
	return err
}
