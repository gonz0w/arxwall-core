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
	return executeObserved(parent, op, budget, outputLimit, childExited, syscall.Kill)
}

// Private seams exercise lost ownership without ever signaling a reused PID.
func executeObserved(parent context.Context, op command, budget time.Duration, outputLimit int, observe func(int) (bool, error), kill func(int, syscall.Signal) error) execution {
	if !waitAvailable {
		return execution{status: Unsupported}
	}
	if parent.Err() != nil {
		return execution{status: contextStatus(parent)}
	}
	ctx, cancel := context.WithTimeout(parent, budget)
	defer cancel()
	c := &capture{left: outputLimit, cancel: cancel}
	outR, outW, err := os.Pipe()
	if err != nil {
		return execution{status: NativeError}
	}
	defer outR.Close()
	defer outW.Close()
	errR, errW, err := os.Pipe()
	if err != nil {
		return execution{status: NativeError}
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
			return execution{status: PermissionDenied}
		}
		return execution{status: NativeError}
	}
	_ = outW.Close()
	_ = errW.Close()
	var wg sync.WaitGroup
	wg.Go(func() { c.drain(outR, true) })
	wg.Go(func() { c.drain(errR, false) })
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	interrupted := false
	observeFailed := false
	lostChild := false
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
			exited, observeErr = observe(cmd.Process.Pid)
			lostChild = errors.Is(observeErr, syscall.ECHILD)
			if observeErr != nil && !errors.Is(observeErr, syscall.EINTR) {
				observeFailed = true
			}
		case <-ctx.Done():
			interrupted = true
		}
		if interrupted || observeFailed {
			break
		}
	}
	if lostChild {
		// An unexpected waiter or SIGCHLD policy may have already reaped the
		// child. The PID is no longer reserved: never signal or wait on it.
		_ = outR.Close()
		_ = errR.Close()
		wg.Wait()
		_ = cmd.Process.Release()
		return execution{status: NativeError}
	}
	// Keep the group leader unreaped until after signaling its group. Its PID
	// cannot be reused to name an unrelated group while the child is a zombie.
	// Even a successful direct child cannot leave descendants holding pipes.
	killErr := kill(-cmd.Process.Pid, syscall.SIGKILL)
	if interrupted || observeFailed {
		_ = outR.Close()
		_ = errR.Close()
	}
	wg.Wait()
	err = cmd.Wait() // Always reap the direct child; no abandoned Wait goroutine.
	switch {
	case c.overflow:
		return execution{status: LimitExceeded}
	case parent.Err() != nil:
		return execution{status: contextStatus(parent)}
	case interrupted:
		return execution{status: Timeout}
	case observeFailed || c.readError:
		return execution{status: NativeError}
	// Darwin can return EPERM when the group contains only an exited child.
	// All executed utilities are unprivileged and cannot change user identity;
	// an owned live group member would make killpg succeed. Preserve the normal
	// exit only when waitid proved termination and both streams reached EOF.
	case killErr != nil && !errors.Is(killErr, syscall.ESRCH) && !(errors.Is(killErr, syscall.EPERM) && exited && streamsDone):
		return execution{status: NativeError}
	case err != nil:
		return execution{status: NativeError}
	default:
		return execution{Ready, append([]byte(nil), c.stdout.Bytes()...)}
	}
}

func contextStatus(ctx context.Context) Status {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return Timeout
	}
	return Canceled
}
