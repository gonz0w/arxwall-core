// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd || darwin || linux

package inventory

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"
)

// command is private: callers cannot supply paths, argv, environment or stdin.
// Tests use private executable fixtures; production selects only fixed reads.
type command struct {
	path string
	args []string
}
type execution struct {
	status Status
	stdout []byte
}
type capture struct {
	mu        sync.Mutex
	left      int
	overflow  bool
	readError bool
	stdout    bytes.Buffer
	cancel    context.CancelFunc
}

func (c *capture) drain(r io.Reader, stdout bool) {
	buffer := make([]byte, 8192)
	for {
		n, err := r.Read(buffer)
		if n > 0 {
			c.mu.Lock()
			keep := min(n, c.left)
			if keep < n {
				c.overflow = true
				c.cancel()
			}
			if stdout {
				_, _ = c.stdout.Write(buffer[:keep])
			}
			c.left -= keep
			c.mu.Unlock()
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				c.mu.Lock()
				c.readError = true
				c.mu.Unlock()
			}
			return
		}
	}
}

func execute(parent context.Context, op command, budget time.Duration, outputLimit int) execution {
	result, _ := executeOwned(parent, op, budget, outputLimit, nil)
	return result
}

// cleanupFacts are recorded by the fixed cleanup core. Tests assert after custody
// ends, so a failed assertion cannot skip a signal, drain, or sole wait.
type cleanupFacts struct {
	pid      int
	signaled bool
	reaped   bool
	killErr  error
	waitErr  error
}

// transfer is a private test-only sole-wait handoff. Custody is surrendered
// BEFORE entering it, even if it panics or calls Goexit. The recipient must reap
// its finite fixture. Production has no callbacks during the ownership interval.
func executeOwned(parent context.Context, op command, budget time.Duration, outputLimit int, transfer func(int)) (result execution, facts cleanupFacts) {
	if !waitAvailable {
		return execution{status: Unsupported}, facts
	}
	if parent.Err() != nil {
		return execution{status: contextStatus(parent)}, facts
	}
	ctx, cancel := context.WithTimeout(parent, budget)
	defer cancel()
	c := &capture{left: outputLimit, cancel: cancel}
	outR, outW, err := os.Pipe()
	if err != nil {
		return execution{status: NativeError}, facts
	}
	defer outR.Close()
	defer outW.Close()
	errR, errW, err := os.Pipe()
	if err != nil {
		return execution{status: NativeError}, facts
	}
	defer errR.Close()
	defer errW.Close()
	cmd := exec.Command(op.path, op.args...)
	cmd.Env = []string{"PATH=/bin:/sbin:/usr/bin:/usr/sbin", "LANG=C", "LC_ALL=C", "TZ=UTC"}
	cmd.Stdin = nil
	cmd.Stdout = outW
	cmd.Stderr = errW
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		if errors.Is(err, os.ErrPermission) {
			return execution{status: PermissionDenied}, facts
		}
		return execution{status: NativeError}, facts
	}
	var wg sync.WaitGroup
	facts.pid = cmd.Process.Pid
	reserved, finished := true, false
	finish := func() {
		if finished {
			return
		}
		finished = true
		if reserved {
			// The unreaped birth binding reserves the group through this final
			// positive signal. Never infer authority from a later PID lookup.
			facts.signaled = true
			facts.killErr = syscall.Kill(-facts.pid, syscall.SIGKILL)
		}
		_ = outW.Close()
		_ = errW.Close()
		_ = outR.Close()
		_ = errR.Close()
		wg.Wait()
		if reserved {
			facts.waitErr = cmd.Wait()
			facts.reaped = cmd.ProcessState != nil
		} else {
			_ = cmd.Process.Release()
		}
	}
	defer finish() // Installed immediately after birth, without fallible hooks.
	if transfer != nil {
		reserved = false
		transfer(facts.pid)
		return execution{status: NativeError}, facts
	}
	_ = outW.Close()
	_ = errW.Close()
	wg.Go(func() { c.drain(outR, true) })
	wg.Go(func() { c.drain(errR, false) })
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	interrupted := false
	observeFailed := false
	streamsDone := false
	exited := false
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for !streamsDone || !exited {
		select {
		case <-done:
			streamsDone = true
			done = nil
		case <-ticker.C:
			var observeErr error
			exited, observeErr = childExited(facts.pid)
			if observeErr != nil && !errors.Is(observeErr, syscall.EINTR) {
				observeFailed = true
				reserved = false // ECHILD or unknown error never grants a new signal/wait.
			}
		case <-ctx.Done():
			interrupted = true
		}
		if interrupted || observeFailed {
			break
		}
	}
	finish()
	killErr := facts.killErr
	err = facts.waitErr
	switch {
	case c.overflow:
		return execution{status: LimitExceeded}, facts
	case parent.Err() != nil:
		return execution{status: contextStatus(parent)}, facts
	case interrupted:
		return execution{status: Timeout}, facts
	case observeFailed || c.readError:
		return execution{status: NativeError}, facts
	// Darwin can return EPERM when the group contains only an exited child.
	// All executed utilities are unprivileged and cannot change user identity;
	// an owned live group member would make killpg succeed. Preserve the normal
	// exit only when waitid proved termination and both streams reached EOF.
	case killErr != nil && !errors.Is(killErr, syscall.ESRCH) && !(errors.Is(killErr, syscall.EPERM) && exited && streamsDone):
		return execution{status: NativeError}, facts
	case err != nil:
		return execution{status: NativeError}, facts
	default:
		return execution{Ready, append([]byte(nil), c.stdout.Bytes()...)}, facts
	}
}

func contextStatus(ctx context.Context) Status {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return Timeout
	}
	return Canceled
}
