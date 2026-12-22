//go:build !linux

package store

import "syscall"

func tcpControl(string, string, syscall.RawConn) error { return nil }
