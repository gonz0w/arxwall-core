// SPDX-License-Identifier: BSD-3-Clause
//go:build cgo && (openbsd || darwin || linux)

package inventory

import (
	"context"
	"errors"
	"os"
	"syscall"
	"testing"
	"time"
)

func TestServiceRunnerReapsAndClosesOwnedResources(t *testing.T) {
	// Warm the runtime's shared poll descriptor before measuring per-read fds.
	_ = execute(context.Background(), command{"/bin/sh", []string{"-c", "exit 0"}}, time.Second, 128)
	directory := "/dev/fd"
	if _, err := os.Stat("/proc/self/fd"); err == nil {
		directory = "/proc/self/fd"
	}
	before, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal("descriptor oracle unavailable")
	}
	for n := 0; n < 12; n++ {
		var pid int
		r := executeObserved(context.Background(), command{"/bin/sh", []string{"-c", "sleep 30 & wait"}}, 40*time.Millisecond, 128,
			func(child int) (bool, error) { pid = child; return childExited(child) }, syscall.Kill)
		if r.status != Timeout || r.stdout != nil || pid == 0 {
			t.Fatal("owned timeout failed")
		}
		var status syscall.WaitStatus
		if _, err := syscall.Wait4(pid, &status, syscall.WNOHANG, nil); !errors.Is(err, syscall.ECHILD) {
			t.Fatal("direct child unreaped")
		}
	}
	after, err := os.ReadDir(directory)
	if err != nil || len(after) != len(before) {
		t.Fatal("runner descriptor leak")
	}
}
