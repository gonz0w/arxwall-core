// SPDX-License-Identifier: BSD-3-Clause
//go:build cgo && (openbsd || darwin || linux)

package inventory

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestCommandBoundaries(t *testing.T) {
	t.Setenv("ARX_PRIVATE", "private-synthetic-value")
	for _, tc := range []struct {
		name, script string
		budget       time.Duration
		cap          int
		want         Status
	}{
		{"ready", "printf fact", time.Second, 128, Ready},
		{"nonzero", "printf sensitive >&2; exit 7", time.Second, 128, NativeError},
		{"overflow", "while :; do printf abcdef; printf ABCDEF >&2; done", time.Second, 127, LimitExceeded},
		{"deadline", "sleep 30 & wait", 50 * time.Millisecond, 128, Timeout},
		{"inherited-environment", "test -z \"$ARX_PRIVATE\"; test \"$LC_ALL\" = C; read x; test -z \"$x\"", time.Second, 128, Ready},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			r := execute(context.Background(), command{"/bin/sh", []string{"-c", tc.script}}, tc.budget, tc.cap)
			if r.status != tc.want || r.status != Ready && r.stdout != nil || time.Since(start) > 2*time.Second {
				t.Fatalf("bounded failure/facts: %+v", r)
			}
		})
	}
	p := filepath.Join(t.TempDir(), "denied")
	if e := os.WriteFile(p, []byte("fixture"), 0600); e != nil {
		t.Fatal(e)
	}
	if r := execute(context.Background(), command{p, nil}, time.Second, 128); r.status != PermissionDenied {
		t.Fatal("denied executable", r)
	}
	if r := execute(context.Background(), command{p + "missing", nil}, time.Second, 128); r.status != NativeError {
		t.Fatal("missing executable", r)
	}
}
func TestExitedLeaderCannotLeaveDescendantHoldingPipes(t *testing.T) {
	p := filepath.Join(t.TempDir(), "child-pid")
	script := fmt.Sprintf("sleep 30 & echo $! > '%s'; exit 0", p)
	r := execute(context.Background(), command{"/bin/sh", []string{"-c", script}}, 100*time.Millisecond, 128)
	if r.status != Timeout {
		t.Fatal("inherited pipes should reach deadline", r)
	}
	b, e := os.ReadFile(p)
	if e != nil {
		t.Fatal(e)
	}
	pid, e := strconv.Atoi(strings.TrimSpace(string(b)))
	if e != nil {
		t.Fatal(e)
	}
	// The orphan may briefly remain a zombie until init reaps it. It must not
	// still execute: ps state Z is acceptable; any other surviving state fails.
	deadline := time.Now().Add(time.Second)
	for syscall.Kill(pid, 0) == nil {
		state := execute(context.Background(), command{"/bin/ps", []string{"-p", strconv.Itoa(pid), "-o", "stat="}}, time.Second, 128)
		if strings.HasPrefix(strings.TrimSpace(string(state.stdout)), "Z") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("descendant survives group cleanup")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
func TestCanceledReadDoesNotStartChild(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := execute(ctx, command{"/bin/sh", []string{"-c", "exit 0"}}, time.Second, 128)
	if r.status != Canceled || r.stdout != nil {
		t.Fatal("canceled execution", r)
	}
}

func TestParentDeadlineRemainsTimeout(t *testing.T) {
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if r := execute(ctx, osRead, time.Second, 128); r.status != Timeout || r.stdout != nil {
		t.Fatal("deadline confused with cancellation", r)
	}
}

func TestLostChildOwnershipNeverSignalsAReusedGroup(t *testing.T) {
	observed := false
	r := executeObserved(context.Background(), command{"/bin/sh", []string{"-c", "printf fact"}}, time.Second, 128,
		func(pid int) (bool, error) {
			var status syscall.WaitStatus
			if _, err := syscall.Wait4(pid, &status, 0, nil); err != nil {
				t.Fatal(err)
			}
			observed = true // Reproduce an unexpected waiter consuming the child.
			return false, syscall.ECHILD
		},
		func(int, syscall.Signal) error { t.Fatal("cleanup signals an unowned process group"); return nil })
	if !observed || r.status != NativeError || r.stdout != nil {
		t.Fatal("lost ownership returns facts", r)
	}
}
