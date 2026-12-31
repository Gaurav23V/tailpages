package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"
)

var errGone = errors.New("service is already gone")

func ownPIDValue() int { return os.Getpid() }

func executeStop(ctx context.Context, api *LocalAPI, ownUnit string, t *stopTarget) error {
	switch t.Kind {
	case "process":
		return stopProcess(ctx, ownUnit, t)
	case "serve":
		return removeServeHandler(ctx, api, t.HostPort, t.Mount, t.HandlerHash)
	default:
		return fmt.Errorf("unknown stop target")
	}
}

func stopProcess(ctx context.Context, ownUnit string, t *stopTarget) error {
	if t.PID <= 1 || t.PID == os.Getpid() || t.StartTime == 0 {
		return fmt.Errorf("refusing to stop pid %d", t.PID)
	}
	start, err := procStartTime(t.PID)
	if err != nil {
		if os.IsNotExist(err) || errors.Is(err, syscall.ESRCH) {
			return errGone
		}
		return err
	}
	if start != t.StartTime {
		return errGone
	}
	if !processOwnedBy(t.PID, uint32(os.Getuid())) {
		return fmt.Errorf("process %d is not owned by this user", t.PID)
	}

	if canStopUnit(t.Unit, ownUnit) {
		if err := stopUserUnit(ctx, t.Unit); err != nil {
			return err
		}
		return nil
	}
	return signalProcess(t.PID, t.StartTime)
}

func canStopUnit(unit, ownUnit string) bool {
	if unit == "" || !unitNameRE.MatchString(unit) {
		return false
	}
	if stringsHasPrefixFold(unit, "user@") {
		return false
	}
	if ownUnit != "" && unit == ownUnit {
		return false
	}
	return true
}

func stringsHasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && s[:len(prefix)] == prefix
}

func stopUserUnit(ctx context.Context, unit string) error {
	cctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, "systemctl", "--user", "stop", "--", unit)
	env := os.Environ()
	hasRuntime := false
	for _, e := range env {
		if len(e) >= len("XDG_RUNTIME_DIR=") && e[:len("XDG_RUNTIME_DIR=")] == "XDG_RUNTIME_DIR=" {
			hasRuntime = true
			break
		}
	}
	if !hasRuntime {
		env = append(env, "XDG_RUNTIME_DIR=/run/user/"+strconv.Itoa(os.Getuid()))
	}
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl --user stop %s: %w: %s", unit, err, trimOutput(out))
	}
	return nil
}

func trimOutput(b []byte) string {
	s := string(b)
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

func signalProcess(pid int, start uint64) error {
	fd, err := pidfdOpen(pid)
	if err != nil {
		if errors.Is(err, syscall.ESRCH) {
			return errGone
		}
		return err
	}
	defer syscall.Close(fd)

	// Verify start time again after opening pidfd; protects against PID reuse
	// in the window between discovery and signalling.
	st, err := procStartTime(pid)
	if err != nil {
		if os.IsNotExist(err) {
			return errGone
		}
		return err
	}
	if st != start {
		return errGone
	}

	if err := pidfdSignal(fd, syscall.SIGTERM); err != nil {
		if errors.Is(err, syscall.ESRCH) {
			return errGone
		}
		return err
	}

	if waitProcessExit(pid, start, 2*time.Second) {
		return nil
	}
	if err := pidfdSignal(fd, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
		return err
	}
	if waitProcessExit(pid, start, 800*time.Millisecond) {
		return nil
	}
	return fmt.Errorf("process %d did not exit", pid)
}

func waitProcessExit(pid int, start uint64, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for {
		state, st, err := readProcStat(pid)
		if err != nil {
			// /proc entry gone.
			return true
		}
		if st != start || state == 'Z' || state == 'X' {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(25 * time.Millisecond)
	}
}
