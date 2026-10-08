// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"strings"
	"testing"
	"time"
)

func TestCombinedOutputCap(t *testing.T) {
	r := bounded(operation{"fixture", "/bin/sh", []string{"-c", "while :; do printf 'abcdefgh'; printf 'ABCDEFGH' >&2; done"}}, 3*time.Second, 127)
	if r.Status != "limit-exceeded" || len(r.Stdout)+len(r.Stderr) != 127 {
		t.Fatalf("unexpected bounded result: %+v", r)
	}
}

func TestDeadlineClosesDescendantPipes(t *testing.T) {
	start := time.Now()
	r := bounded(operation{"fixture", "/bin/sh", []string{"-c", "sleep 30 & wait"}}, 50*time.Millisecond, 128)
	if r.Status != "timeout" || time.Since(start) > 2*time.Second {
		t.Fatalf("deadline/group cleanup failed: %+v", r)
	}
}

func TestInheritedEnvironmentIsAbsent(t *testing.T) {
	t.Setenv("ARXWALL_TEST_PRIVATE_VALUE", "synthetic-private")
	r := bounded(operation{"fixture", "/usr/bin/env", nil}, time.Second, 4096)
	if r.Status != "ok" || strings.Contains(r.Stdout, "ARXWALL_TEST_PRIVATE_VALUE") {
		t.Fatalf("environment boundary failed: %+v", r)
	}
}

func TestSuccessfulAndNonzeroExitRemainDistinct(t *testing.T) {
	for _, tc := range []struct {
		code   string
		status string
		exit   int
	}{{"0", "ok", 0}, {"7", "nonzero-exit", 7}} {
		r := bounded(operation{"fixture", "/bin/sh", []string{"-c", "printf output; exit " + tc.code}}, time.Second, 128)
		if r.Status != tc.status || r.Exit != tc.exit || r.Stdout != "output" {
			t.Fatalf("exit semantics lost: %+v", r)
		}
	}
}

func TestMissingExecutableIsExecutionError(t *testing.T) {
	r := bounded(operation{"fixture", t.TempDir() + "/missing", nil}, time.Second, 128)
	if r.Status != "execution-error" || r.Exit != -1 {
		t.Fatalf("unexpected result: %+v", r)
	}
}

func TestInheritedStdinIsClosed(t *testing.T) {
	r := bounded(operation{"fixture", "/bin/sh", []string{"-c", "read value; test -z \"$value\""}}, time.Second, 128)
	if r.Status != "ok" {
		t.Fatalf("stdin not closed: %+v", r)
	}
}

func TestSignalIsDifferentFromMissingExecutable(t *testing.T) {
	r := bounded(operation{"fixture", "/bin/sh", []string{"-c", "kill -TERM $$"}}, time.Second, 128)
	if r.Status != "signal" || r.Exit != -1 || r.Signal != 15 {
		t.Fatalf("signal semantics lost: %+v", r)
	}
}
