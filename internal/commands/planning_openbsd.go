//go:build openbsd && amd64 && cgo && arxwall_commissioned

// SPDX-License-Identifier: BSD-3-Clause
package commands

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/gonz0w/arxwall-core/internal/management"
	"github.com/gonz0w/arxwall-core/internal/observation"
)

func servePlanning(ctx context.Context, mode string, out, diagnostic io.Writer) int {
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		fmt.Fprintln(diagnostic, management.ErrIdentity)
		return 1
	}
	var inherited *os.File
	if mode == "planning-worker" || mode == "changes-worker" {
		// The supervisor passes the locked profile as descriptor 3 and owns
		// the only writer to the child's stdin. EOF revokes the worker.
		info, err := os.Stdin.Stat()
		if err != nil || info.Mode()&os.ModeNamedPipe == 0 {
			return 1
		}
		inherited = os.NewFile(3, "planning lease")
		if inherited == nil {
			return 1
		}
		parent, cancel := context.WithCancel(ctx)
		defer cancel()
		go func() { var b [1]byte; _, _ = os.Stdin.Read(b[:]); cancel() }()
		ctx = parent
	}
	lease, err := management.LockPlanningStartup(inherited)
	if err != nil {
		fmt.Fprintln(diagnostic, management.ErrPlanning)
		return 1
	}
	defer lease.Close()
	if worker := supervisedWorker(mode); worker != "" {
		err := runPlanningSupervisor(ctx, func() time.Duration {
			start := time.Now()
			runPlanningChild(ctx, lease, worker, out, diagnostic)
			return time.Since(start)
		}, func(d time.Duration) {
			select {
			case <-ctx.Done():
			case <-time.After(d):
			}
		})
		if err != nil {
			fmt.Fprintln(diagnostic, err)
			return 1
		}
		return 0
	}
	cache, err := observation.New()
	if err != nil {
		fmt.Fprintln(diagnostic, "observation startup failed")
		return 1
	}
	listen := management.ListenCommissioned
	label := "Planning API listening on "
	if mode == "serve-changes" || mode == "changes-worker" {
		listen = management.ListenChanges
		label = "Firewall review API listening on "
	}
	server, addr, err := listen(ctx, cache)
	if err != nil {
		fmt.Fprintln(diagnostic, err)
		return 1
	}
	if err := runForeground(ctx, cache, server, out, label+addr); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(diagnostic, err)
		return 1
	}
	return 0
}

// One child at a time, under the original unprivileged identity. Wait
// reaps it before the restart budget can permit another attempt.
func runPlanningChild(ctx context.Context, lease *os.File, worker string, out, diagnostic io.Writer) {
	reader, writer, err := os.Pipe()
	if err != nil {
		return
	}
	defer writer.Close()
	child := exec.CommandContext(ctx, "/usr/local/sbin/arxwall-core", worker)
	child.Env = []string{"PATH=/bin:/usr/bin", "HOME=/var/empty"}
	child.Dir = "/"
	child.Stdin = reader
	child.Stdout = out
	child.Stderr = diagnostic
	child.ExtraFiles = []*os.File{lease}
	child.Cancel = func() error { return child.Process.Signal(syscall.SIGTERM) }
	child.WaitDelay = 8 * time.Second
	err = child.Start()
	reader.Close()
	if err != nil {
		fmt.Fprintln(diagnostic, "planning worker start failed")
		return
	}
	if err = child.Wait(); ctx.Err() == nil && err != nil {
		fmt.Fprintln(diagnostic, "planning worker exited unexpectedly")
	}
}
