// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type rulePauseState int

const (
	rulePauseInvalid rulePauseState = iota
	rulePauseRunning
	rulePauseStopped
)

type rulePauseOps struct {
	state    func(context.Context) rulePauseState
	children func(context.Context) (childless, valid bool)
	signal   func(syscall.Signal) bool
	wait     func(context.Context, time.Duration) error
}

// Distinguish a legitimate child from an invalid/incomplete native observation.
// Both prevent installation; only a valid child observation permits waiting.
func rulePauseChildren(data []byte, pid int) (bool, bool) {
	if pid <= 0 || len(data) == 0 || len(data) > 2<<20 || data[len(data)-1] != '\n' {
		return false, false
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 || len(fields) > 65536 {
		return false, false
	}
	clear := true
	for _, field := range fields {
		n, e := strconv.ParseUint(field, 10, 31)
		if e != nil || strconv.FormatUint(n, 10) != field {
			return false, false
		}
		if n == uint64(pid) {
			clear = false
		}
	}
	return clear, true
}

func rulePauseWaitState(ctx context.Context, ops rulePauseOps, want rulePauseState) bool {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	for ctx.Err() == nil {
		state := ops.state(ctx)
		if state == rulePauseInvalid {
			return false
		}
		if state == want {
			return ctx.Err() == nil
		}
		if ops.wait(ctx, 10*time.Millisecond) != nil {
			return false
		}
	}
	return false
}

// Acquisition precedes fixture installation/fault injection. A periodic native
// collection may start between the running and stopped child snapshots. Resume
// only the owned Core and let it finish naturally, then acquire again; never
// signal a discovered child or accept a stopped Core with children.
func acquireRulePause(ctx context.Context, ops rulePauseOps) (resume func() bool, detail string, err error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	paused := false
	resumeFailed := false
	resume = func() bool {
		if resumeFailed {
			return false
		}
		if !paused {
			return true
		}
		if !ops.signal(syscall.SIGCONT) {
			resumeFailed = true
			return false
		}
		paused = false
		// Cleanup remains bounded even after acquisition/owner cancellation.
		resumeFailed = !rulePauseWaitState(context.Background(), ops, rulePauseRunning)
		return !resumeFailed
	}
	defer func() {
		if err != nil && !resume() {
			err = errContract
		}
	}()
	for ctx.Err() == nil {
		detail = "running-owned-core"
		if ops.state(ctx) != rulePauseRunning {
			return resume, detail, errContract
		}
		detail = "running-child-snapshot"
		clear, valid := ops.children(ctx)
		if !valid {
			return resume, detail, errContract
		}
		if !clear {
			if ops.wait(ctx, 20*time.Millisecond) != nil {
				return resume, detail, errContract
			}
			continue
		}
		detail = "owned-stop"
		if !ops.signal(syscall.SIGSTOP) {
			return resume, detail, errContract
		}
		paused = true
		detail = "stopped-owned-core"
		if !rulePauseWaitState(ctx, ops, rulePauseStopped) {
			return resume, detail, errContract
		}
		detail = "stopped-child-snapshot"
		clear, valid = ops.children(ctx)
		if !valid {
			return resume, detail, errContract
		}
		if clear {
			if ctx.Err() != nil {
				return resume, "acquisition-deadline", errContract
			}
			return resume, "", nil
		}
		detail = "raced-collection-resume"
		if !resume() || ops.wait(ctx, 20*time.Millisecond) != nil {
			return resume, detail, errContract
		}
	}
	return resume, "acquisition-deadline", errContract
}
