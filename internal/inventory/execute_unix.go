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
	result, _ := executeOwned(parent, op, budget, outputLimit, nil, nil)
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

// launchSample is only supplied by the fixed native diagnostic. It records
// the parent around Start, including installation of the cleanup guard.
// No hooks or assertions run while the child is in our custody.
type launchSample struct {
	before, after       syscall.Rusage
	beforeErr, afterErr error
	elapsed             time.Duration
}

// transfer is a private test-only sole-wait handoff. Custody is surrendered
// BEFORE entering it, even if it panics or calls Goexit. The recipient must reap
// its finite fixture. Production has no callbacks during the ownership interval.
func executeOwned(parent context.Context, op command, budget time.Duration, outputLimit int, sample *launchSample, transfer func(int)) (result execution, facts cleanupFacts) {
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
	// Pipe setup consumes the command budget. The deadline can pass before
	// the context timer runs, so check the clock at the launch boundary too.
	if ctx.Err() != nil {
		return execution{status: contextStatus(ctx)}, facts
	}
	deadline, _ := ctx.Deadline() // WithTimeout always provides a deadline.
	if !time.Now().Before(deadline) {
		return execution{status: Timeout}, facts
	}
	var started time.Time
	if sample != nil {
		sample.beforeErr = syscall.Getrusage(syscall.RUSAGE_SELF, &sample.before)
		started = time.Now()
	}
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
	if sample != nil {
		sample.elapsed = time.Since(started)
		sample.afterErr = syscall.Getrusage(syscall.RUSAGE_SELF, &sample.after)
	}
	if transfer != nil {
		reserved = false
		transfer(facts.pid)
		return execution{status: NativeError}, facts
	}
	_ = outW.Close()
	_ = errW.Close()
	// Neither a running command nor an exited leader with inherited pipes
	// can finish before both drains return. Wait for those events instead of
	// polling waitid throughout every read. Buffered sends also let finish
	// join both drains when cancellation wins.
	drained := make(chan struct{}, 2)
	wg.Go(func() { c.drain(outR, true); drained <- struct{}{} })
	wg.Go(func() { c.drain(errR, false); drained <- struct{}{} })
	pending := 2
	for pending > 0 && ctx.Err() == nil {
		select {
		case <-drained:
			pending--
		case <-ctx.Done():
		}
	}
	streamsDone := pending == 0
	exited := false
	var retry *time.Ticker
	// EOF alone cannot prove exit. Check the reserved leader immediately,
	// retrying only if it closed its descriptors before exiting or waitid
	// was interrupted. Never reap before final group cleanup.
	for streamsDone && ctx.Err() == nil {
		var observeErr error
		exited, observeErr = childExited(facts.pid)
		if observeErr != nil && !errors.Is(observeErr, syscall.EINTR) {
			reserved = false // ECHILD or unknown error never grants a new signal/wait.
			break
		}
		if exited {
			break
		}
		if retry == nil {
			retry = time.NewTicker(10 * time.Millisecond)
			defer retry.Stop()
		}
		select {
		case <-ctx.Done():
		case <-retry.C:
		}
	}
	interrupted := ctx.Err() != nil || !time.Now().Before(deadline)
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
	case !reserved || c.readError:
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
		return execution{Ready, c.stdout.Bytes()}, facts
	}
}

func contextStatus(ctx context.Context) Status {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return Timeout
	}
	return Canceled
}
