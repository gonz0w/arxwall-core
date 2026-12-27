// SPDX-License-Identifier: BSD-3-Clause
//go:build cgo && (openbsd || darwin || linux)

package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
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
		{"early-eof-success", "printf fact; exec 1>&- 2>&-; sleep 0.1; exit 0", time.Second, 128, Ready},
		{"early-eof-failure", "printf fact; exec 1>&- 2>&-; sleep 0.1; exit 7", time.Second, 128, NativeError},
		{"early-eof-deadline", "printf fact; exec 1>&- 2>&-; sleep 2", 100 * time.Millisecond, 128, Timeout},
		{"nonzero", "printf sensitive >&2; exit 7", time.Second, 128, NativeError},
		{"overflow", "i=0; while [ \"$i\" -lt 256 ]; do printf abcdef; printf ABCDEF >&2; i=$((i+1)); done", time.Second, 127, LimitExceeded},
		{"deadline", "sleep 2 & wait", 50 * time.Millisecond, 128, Timeout},
		{"inherited-environment", "test -z \"$ARX_PRIVATE\"; test \"$LC_ALL\" = C; read x; test -z \"$x\"", time.Second, 128, Ready},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			r := execute(context.Background(), command{"/bin/sh", []string{"-c", tc.script}}, tc.budget, tc.cap)
			if tc.want == Ready && strings.HasPrefix(tc.name, "early-eof") && string(r.stdout) != "fact" {
				t.Fatal("missing output from command that closed its streams early")
			}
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
func TestCommandCombinedOutputLimit(t *testing.T) {
	// A complete readiness frame can fit by itself while the two streams
	// together exceed the worker's 64-byte allowance.
	const frame = "AXR1???????11??\n"
	const limit = 64
	diagnostic := strings.Repeat("d", limit-len(frame))
	const stdoutFirst = `printf '%s' "$1"; printf '%s' "$2" >&2`
	const stderrFirst = `printf '%s' "$2" >&2; printf '%s' "$1"`
	for _, tc := range []struct {
		name, script, out, diagnostic string
		want                          Status
	}{
		{"exact stdout first", stdoutFirst, frame, diagnostic, Ready},
		{"exact stderr first", stderrFirst, frame, diagnostic, Ready},
		{"extra diagnostic byte", stdoutFirst, frame, diagnostic + "d", LimitExceeded},
		{"extra stdout byte", stderrFirst, frame + "x", diagnostic, LimitExceeded},
		{"failed after complete frame", stdoutFirst + "; exit 7", frame, diagnostic, NativeError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			op := command{"/bin/sh", []string{"-c", tc.script, "fixture", tc.out, tc.diagnostic}}
			r, facts := executeOwned(context.Background(), op, time.Second, limit, nil, nil)
			if facts.pid <= 1 || !facts.signaled || !facts.reaped {
				t.Fatalf("missing cleanup: %+v", facts)
			}
			assertTerminalAbsence(t, facts.pid)
			if r.status != tc.want {
				t.Fatalf("got %s, want %s", r.status, tc.want)
			}
			if tc.want == Ready && string(r.stdout) != frame || tc.want != Ready && r.stdout != nil {
				t.Fatal("output must contain only the complete frame on success and no bytes on failure")
			}
		})
	}
}

func TestMeasuredCommandRetainsCleanupAndResult(t *testing.T) {
	for _, tc := range []struct {
		script string
		want   Status
	}{
		{"printf fact", Ready},
		{"printf fact; exit 1", NativeError},
		{"printf fact; sleep 2", Timeout},
	} {
		var sample launchSample
		r, f := executeOwned(context.Background(), command{"/bin/sh", []string{"-c", tc.script}}, 500*time.Millisecond, 128, &sample, nil)
		if r.status != tc.want || !f.signaled || !f.reaped || sample.elapsed <= 0 || sample.beforeErr != nil || sample.afterErr != nil {
			t.Fatal("measurement changed command status or ownership", r.status, f)
		}
		if tc.want == Ready && string(r.stdout) != "fact" || tc.want != Ready && r.stdout != nil {
			t.Fatal("measurement changed result visibility")
		}
		assertTerminalAbsence(t, f.pid)
	}
}

func TestExitedLeaderCannotLeaveDescendantHoldingPipes(t *testing.T) {
	p := filepath.Join(t.TempDir(), "child-pid")
	script := fmt.Sprintf("sleep 2 & echo $! > '%s'; exit 0", p)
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

func TestCancelActiveCommandDiscardsPartialOutput(t *testing.T) {
	for _, tc := range []struct{ name, streams string }{
		{"open-pipes", ""},
		{"early-eof", "exec 1>&- 2>&-"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			marker := filepath.Join(t.TempDir(), "running")
			// Publish the marker only after writing both streams and starting
			// a descendant. No PID obtained from the fixture grants custody.
			script := "printf partial; printf diagnostic >&2\n" + tc.streams + `
sleep 10 &
: > "$1"
wait`
			op := command{"/bin/sh", []string{"-c", script, "fixture", marker}}
			started := make(chan bool, 1)
			go func() {
				for {
					if _, err := os.Stat(marker); err == nil {
						cancel()
						started <- true
						return
					}
					select {
					case <-ctx.Done():
						started <- false
						return
					case <-time.After(5 * time.Millisecond):
					}
				}
			}()
			r, facts := executeOwned(ctx, op, 3*time.Second, 128, nil, nil)
			cancel()
			if !<-started || facts.pid <= 1 || !facts.signaled || facts.killErr != nil || !facts.reaped {
				t.Fatalf("active cancellation lost group cleanup: %+v", facts)
			}
			assertTerminalAbsence(t, facts.pid)
			if r.status != Canceled || r.stdout != nil {
				t.Fatalf("cancellation exposed output or wrong status: %+v", r)
			}
		})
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
	r, facts := executeOwned(context.Background(), command{"/bin/sh", []string{"-c", "printf fact"}}, time.Second, 128, nil,
		func(pid int) {
			if err := reapTransferredFixture(pid); err != nil {
				t.Fatal(err)
			}
			observed = true // Explicitly transferred sole wait, never reacquired.
		})
	if !observed || r.status != NativeError || r.stdout != nil || facts.signaled || facts.reaped {
		t.Fatal("lost ownership returns facts or claims cleanup", r)
	}
	assertTerminalAbsence(t, facts.pid)
}

func assertTerminalAbsence(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) && errors.Is(syscall.Kill(-pid, 0), syscall.ESRCH) {
			if folder := os.Getenv("SUITE_OWNERSHIP_EVIDENCE"); folder != "" {
				file, err := os.CreateTemp(folder, "arx-terminal-*.json")
				if err != nil {
					t.Fatal(err)
				}
				err = json.NewEncoder(file).Encode(map[string]any{"pid": pid, "group": pid, "independent_pid_absent": true, "independent_group_absent": true})
				closeErr := file.Close()
				if err != nil || closeErr != nil {
					t.Fatal("terminal evidence publication failed")
				}
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("PID or original group still present")
}

func TestTransferredWaitUnwindNeverSignalsOrWaitsAgain(t *testing.T) {
	for _, goexit := range []bool{false, true} {
		t.Run(fmt.Sprint(goexit), func(t *testing.T) {
			var pid int
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer func() { _ = recover() }()
				_, _ = executeOwned(context.Background(), command{"/bin/sh", []string{"-c", "printf finite"}}, time.Second, 128, nil,
					func(born int) {
						pid = born
						if err := reapTransferredFixture(born); err != nil {
							panic(err)
						}
						if goexit {
							runtime.Goexit()
						}
						panic("synthetic unwind after transferred sole wait")
					})
			}()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("unwind did not finish")
			}
			if pid <= 1 {
				t.Fatal("fixture never born")
			}
			assertTerminalAbsence(t, pid)
		})
	}
}

// The explicit transfer recipient consumes the real terminal wait, retrying
// EINTR without extending this finite fixture's original wait deadline.
func reapTransferredFixture(pid int) error {
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		var status syscall.WaitStatus
		waited, err := syscall.Wait4(pid, &status, syscall.WNOHANG, nil)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if waited == pid {
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return fmt.Errorf("finite transferred fixture did not terminate")
}
