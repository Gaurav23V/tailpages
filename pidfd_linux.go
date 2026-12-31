//go:build linux

package main

import (
	"syscall"
)

// Linux syscall numbers for pidfd operations (asm-generic and x86_64).
const (
	sysPidfdOpen       = 434
	sysPidfdSendSignal = 424
)

func pidfdOpen(pid int) (int, error) {
	r, _, errno := syscall.Syscall(sysPidfdOpen, uintptr(pid), 0, 0)
	if errno != 0 {
		return -1, errno
	}
	return int(r), nil
}

func pidfdSignal(fd int, sig syscall.Signal) error {
	_, _, errno := syscall.Syscall6(sysPidfdSendSignal, uintptr(fd), uintptr(sig), 0, 0, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}
