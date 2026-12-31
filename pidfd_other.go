//go:build !linux

package main

import (
	"fmt"
	"syscall"
)

func pidfdOpen(pid int) (int, error) {
	return -1, fmt.Errorf("pidfd is only supported on Linux")
}

func pidfdSignal(fd int, sig syscall.Signal) error {
	return fmt.Errorf("pidfd is only supported on Linux")
}
