// SPDX-License-Identifier: BSD-3-Clause
// This research executable is never a privileged production helper.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"syscall"
	"time"
)

type operation struct {
	ID   string
	Path string
	Args []string
}

// No caller-supplied command, argument, environment or path reaches exec.
var operations = []operation{
	{"os", "/sbin/sysctl", []string{"kern.ostype", "kern.osrelease", "hw.machine"}},
	{"interfaces", "/sbin/ifconfig", []string{"-a"}},
	{"interface-counters", "/usr/bin/netstat", []string{"-inb"}},
	{"routes", "/usr/bin/netstat", []string{"-rn"}},
	{"pf-status", "/sbin/pfctl", []string{"-s", "info"}},
	{"pf-labels", "/sbin/pfctl", []string{"-s", "labels"}},
	{"dhcpd-health", "/usr/sbin/rcctl", []string{"check", "dhcpd"}},
	{"unbound-health", "/usr/sbin/rcctl", []string{"check", "unbound"}},
	{"ntpd-health", "/usr/sbin/rcctl", []string{"check", "ntpd"}},
	{"iked-health", "/usr/sbin/rcctl", []string{"check", "iked"}},
}

type result struct {
	ID        string `json:"id"`
	Exit      int    `json:"exit"`
	Status    string `json:"status"`
	Signal    int    `json:"signal,omitempty"`
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr"`
	ElapsedMS int64  `json:"elapsed_ms"`
}

type capture struct {
	mu        sync.Mutex
	remaining int
	overflow  bool
	cancel    context.CancelFunc
	stdout    bytes.Buffer
	stderr    bytes.Buffer
}

type output struct {
	c      *capture
	stderr bool
}

func (w output) Write(p []byte) (int, error) {
	w.c.mu.Lock()
	defer w.c.mu.Unlock()
	n := len(p)
	if n > w.c.remaining {
		n = w.c.remaining
		w.c.overflow = true
		w.c.cancel()
	}
	b := &w.c.stdout
	if w.stderr {
		b = &w.c.stderr
	}
	_, _ = b.Write(p[:n])
	w.c.remaining -= n
	return len(p), nil // Drain already-piped bytes without retaining them.
}

func bounded(op operation, deadline time.Duration, capBytes int) result {
	ctx, cancel := context.WithTimeout(context.Background(), deadline)
	defer cancel()
	c := &capture{remaining: capBytes, cancel: cancel}
	cmd := exec.CommandContext(ctx, op.Path, op.Args...)
	cmd.Env = []string{"PATH=/bin:/sbin:/usr/bin:/usr/sbin", "LC_ALL=C", "LANG=C", "PAGER=cat"}
	cmd.Stdin = nil
	cmd.Stdout, cmd.Stderr = output{c, false}, output{c, true}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 200 * time.Millisecond
	start := time.Now()
	err := cmd.Run()
	// Kill any remaining grandchildren even after a successful direct child exit.
	if cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	r := result{ID: op.ID, Exit: -1, Status: "execution-error", ElapsedMS: time.Since(start).Milliseconds()}
	if cmd.ProcessState != nil {
		r.Exit = cmd.ProcessState.ExitCode()
	}
	switch {
	case c.overflow:
		r.Status = "limit-exceeded"
	case ctx.Err() != nil:
		r.Status = "timeout"
	case cmd.ProcessState != nil && r.Exit == -1:
		r.Status = "signal"
		if status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok {
			r.Signal = int(status.Signal())
		}
	case err == nil:
		r.Status = "ok"
	case r.Exit >= 0:
		r.Status = "nonzero-exit" // Permission and health semantics need native interpretation.
	}
	r.Stdout, r.Stderr = c.stdout.String(), c.stderr.String()
	return r
}

func runtimeProbe() error {
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 100 {
				b := make([]byte, 32*1024)
				b[0] = 1
				runtime.KeepAlive(b)
				time.Sleep(time.Millisecond)
			}
		})
	}
	wg.Wait()
	runtime.GC()
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"runtime": runtime.Version(), "os": runtime.GOOS, "arch": runtime.GOARCH, "runtime_probe": "passed"})
}

func main() {
	if runtime.GOOS != "openbsd" || runtime.GOARCH != "amd64" || len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "disposable OpenBSD AMD64 research only")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "runtime":
		if runtimeProbe() != nil {
			os.Exit(1)
		}
	case "observe":
		results := make([]result, 0, len(operations))
		for _, op := range operations {
			results = append(results, bounded(op, 3*time.Second, 4<<20))
		}
		if json.NewEncoder(os.Stdout).Encode(map[string]any{"runtime": runtime.Version(), "uid": os.Geteuid(), "results": results}) != nil {
			os.Exit(1)
		}
	default:
		fmt.Fprintln(os.Stderr, "unknown research mode")
		os.Exit(2)
	}
}
