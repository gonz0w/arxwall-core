// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

const workerOriginal = "/home/arxwall-supervision/worker.original"
const workerTarget = "/home/arxwall-startup/jail/worker"
const workerLauncher = "/home/arxwall-supervision/launcher"

var workerFailureChecks = []string{
	"worker-fixed-inputs-and-reserved-identity-preflight",
	"worker-initial-native-counter-bracket",
	"worker-closed-output-stall-timeout-and-recovery",
	"worker-retained-output-descendant-timeout-and-recovery",
	"worker-output-overflow-denial-and-recovery",
	"worker-complete-frame-failed-exit-denial-and-recovery",
	"worker-malformed-successful-frame-denial-and-recovery",
	"worker-closed-output-descendant-cleanup-and-recovery",
	"worker-process-cap-descendant-cleanup-and-recovery",
	"worker-original-image-restored-and-reserved-identity-empty",
}

type WorkerFailureReport struct {
	Version int      `json:"version"`
	Kind    string   `json:"kind"`
	Profile string   `json:"profile"`
	Passed  []string `json:"passed"`
}

func fixedWorkerFile(path string) ([]byte, error) {
	for p := filepath.Dir(path); p != "/"; p = filepath.Dir(p) {
		f, e := os.Lstat(p)
		if e != nil || !f.IsDir() || f.Mode().Perm()&0022 != 0 {
			return nil, errContract
		}
		s, ok := f.Sys().(*syscall.Stat_t)
		if !ok || s.Uid != 0 {
			return nil, errContract
		}
	}
	f, e := os.Lstat(path)
	if e != nil || !f.Mode().IsRegular() || f.Mode().Perm() != 0555 || f.Size() <= 0 || f.Size() > 32<<20 {
		return nil, errContract
	}
	s, ok := f.Sys().(*syscall.Stat_t)
	if !ok || s.Uid != 0 || s.Nlink != 1 {
		return nil, errContract
	}
	data, e := os.ReadFile(path)
	if e != nil || int64(len(data)) != f.Size() {
		return nil, errContract
	}
	return data, nil
}

func workerClean(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	until := time.Now().Add(2 * time.Second)
	for ctx.Err() == nil {
		// Real/effective UID/GID columns are numeric; raw rows remain private.
		data, ok := command(ctx, "/bin/ps", "-axo", "pid=,ruid=,uid=,rgid=,gid=")
		if !ok {
			return false
		}
		if ctx.Err() == nil && time.Now().Before(until) && workerUIDAbsent(data) {
			return true
		}
		if time.Now().After(until) {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(10 * time.Millisecond):
		}
	}
	return false
}

func installWorker(ctx context.Context, source string, want [32]byte) bool {
	// Only literal prepared fixture paths reach here, with no live workers.
	data, e := fixedWorkerFile(source)
	if e != nil || sha256.Sum256(data) != want || !workerClean(ctx) {
		return false
	}
	out, ok := command(ctx, "/usr/bin/install", "-m", "555", source, workerTarget)
	if !ok || len(out) != 0 {
		return false
	}
	data, e = fixedWorkerFile(workerTarget)
	return e == nil && sha256.Sum256(data) == want
}

func launchWorker(ctx context.Context) (int, []byte, time.Duration, bool) {
	ctx, cancel := context.WithTimeout(ctx, 9*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, workerLauncher)
	c.Env = cleanEnvironment()
	c.WaitDelay = 2 * time.Second
	out, diagnostic := &limitBuffer{limit: workerFrameLimit}, &limitBuffer{limit: 256}
	c.Stdout, c.Stderr = out, diagnostic
	start := time.Now()
	e := c.Run() // Wait drains output to actual EOF and reaps the owned launcher.
	elapsed := time.Since(start)
	code := 0
	if e != nil {
		var exit *exec.ExitError
		if !errors.As(e, &exit) || exit.ExitCode() < 0 {
			return 0, nil, elapsed, false
		}
		code = exit.ExitCode()
	}
	return code, out.data, elapsed, ctx.Err() == nil && len(diagnostic.data) == 0 && elapsed < 9*time.Second && workerClean(ctx)
}

func workerOutcome(mode, code int, data []byte, elapsed time.Duration) bool {
	if elapsed < 0 || elapsed >= 9*time.Second {
		return false
	}
	want := []int{0, 72, 72, 73, 74, 75, 0, 0}
	if mode < 1 || mode > 7 || code != want[mode] {
		return false
	}
	if mode == 1 || mode == 2 {
		return len(data) == 0 && elapsed >= 2500*time.Millisecond
	}
	if mode <= 5 {
		return len(data) == 0
	}
	// Only these controlled fixtures may return an exact synthetic empty frame.
	// It is never compared to real counters or called a native observation.
	return bytes.Equal(data, []byte(emptyWorkerFrame))
}

func RunWorkerFailures(ctx context.Context, disposable bool) (report WorkerFailureReport, err error) {
	if !disposable || runtime.GOOS != "openbsd" || runtime.GOARCH != "amd64" || os.Getuid() != 0 || os.Geteuid() != 0 {
		return report, errors.New("explicit root disposable worker fixture required")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	release, ok := command(ctx, "/sbin/sysctl", "-n", "kern.osrelease")
	if !ok || strings.TrimSpace(string(release)) != pressureRelease {
		return report, errContract
	}
	report = WorkerFailureReport{1, "independent-worker-failure-matrix-not-full-m1-acceptance", pressureProfile, nil}
	stage := workerFailureChecks[0]
	defer func() {
		if err != nil {
			err = fmt.Errorf("worker qualification failed: %s", stage)
		}
	}()
	original, e := fixedWorkerFile(workerOriginal)
	if e != nil {
		return report, errContract
	}
	originalHash := sha256.Sum256(original)
	if _, e = fixedWorkerFile(workerLauncher); e != nil {
		return report, errContract
	}
	target, e := fixedWorkerFile(workerTarget)
	if e != nil || sha256.Sum256(target) != originalHash || !workerClean(ctx) {
		return report, errContract
	}
	hashes := make([][32]byte, 8)
	for mode := 1; mode <= 7; mode++ {
		data, e := fixedWorkerFile(fmt.Sprintf("/home/arxwall-supervision/fixture-%d", mode))
		if e != nil {
			return report, errContract
		}
		hashes[mode] = sha256.Sum256(data)
	}
	report.Passed = append(report.Passed, stage)
	// Restore only after independent cleanup. Failure with unresolved processes
	// aborts this fixture and leaves reconciliation to owned-VM teardown.
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if !installWorker(cleanup, workerOriginal, originalHash) {
			err = errContract
		}
	}()
	s := &suite{ctx: ctx}
	healthy := func() bool {
		if !installWorker(ctx, workerOriginal, originalHash) {
			return false
		}
		before, e := s.ruleOracle()
		if e != nil {
			return false
		}
		code, data, _, ok := launchWorker(ctx)
		rows, valid := workerRows(data)
		after, e := s.ruleOracle()
		return ok && code == 0 && valid && e == nil && ruleBracket(before, rows, after)
	}
	stage = workerFailureChecks[1]
	if !healthy() {
		return report, errContract
	}
	report.Passed = append(report.Passed, stage)
	for mode := 1; mode <= 7; mode++ {
		stage = workerFailureChecks[mode+1]
		if !installWorker(ctx, fmt.Sprintf("/home/arxwall-supervision/fixture-%d", mode), hashes[mode]) {
			return report, errContract
		}
		code, data, elapsed, ok := launchWorker(ctx)
		if !ok || !workerOutcome(mode, code, data, elapsed) || !healthy() {
			return report, errContract
		}
		report.Passed = append(report.Passed, stage)
	}
	stage = workerFailureChecks[9]
	target, e = fixedWorkerFile(workerTarget)
	if e != nil || sha256.Sum256(target) != originalHash || !workerClean(ctx) {
		return report, errContract
	}
	report.Passed = append(report.Passed, stage)
	return report, nil
}
