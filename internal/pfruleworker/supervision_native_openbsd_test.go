//go:build openbsd && cgo

// SPDX-License-Identifier: BSD-3-Clause

package pfruleworker

import (
	"context"
	"errors"
	"flag"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

var supervisionFixture = flag.Bool("rule-supervision-fixture", false, "prepared disposable supervision fixture")

func TestNativeRuleSupervision(t *testing.T) {
	if !*supervisionFixture {
		t.Skip("requires disposable native fixture")
	}
	if os.Geteuid() != 0 {
		t.Fatal("requires root fixture controller")
	}
	profile, err := exec.Command("/home/arxwall-supervision/signal-profile").Output()
	if err != nil || string(profile) != "reserved-thread-signal-refused\n" {
		t.Fatal("unexpected libc reserved-signal profile", err)
	}
	const jailWorker = "/home/arxwall-startup/jail/worker"
	install := func(source string) {
		t.Helper()
		out, err := exec.Command("/usr/bin/install", "-m", "555", source, jailWorker).CombinedOutput()
		if err != nil {
			t.Fatalf("fixture install: %v %s", err, out)
		}
	}
	noWorkers := func() {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for {
			out, err := exec.Command("/bin/ps", "-ax", "-o", "uid=,pid=").Output()
			if err != nil {
				t.Fatal("independent process check failed", err)
			}
			found := false
			for _, line := range strings.Split(string(out), "\n") {
				fields := strings.Fields(line)
				if len(fields) == 2 && fields[0] == "32765" {
					found = true
				}
			}
			if !found {
				return
			}
			if time.Now().After(deadline) {
				t.Fatal("dedicated fixture UID still has processes")
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	launch := func(code int, args ...string) []byte {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "/home/arxwall-supervision/launcher", args...).Output()
		actual := 0
		if err != nil {
			var exit *exec.ExitError
			if !errors.As(err, &exit) {
				t.Fatal("launcher failed", err)
			}
			actual = exit.ExitCode()
		}
		if actual != code {
			t.Fatalf("launcher outcome %d, expected %d", actual, code)
		}
		if code != 0 && len(out) != 0 {
			t.Fatal("rejected worker emitted facts")
		}
		noWorkers()
		return out
	}
	normal := func() {
		t.Helper()
		install("/home/arxwall-supervision/worker.original")
		before := oracle(t)
		data := launch(0)
		actual, err := Decode(data)
		if err != nil || actual.Scanned != 5 || len(actual.Counters) != 3 {
			t.Fatal("wrong supervised facts", err)
		}
		checkOracle(t, before, actual, oracle(t))
	}
	noWorkers()
	normal()
	launch(71, "--unexpected")
	for _, item := range []struct{ mode, code int }{{1, 72}, {2, 72}, {3, 73}, {4, 74}, {5, 75}, {6, 0}, {7, 0}} {
		install("/home/arxwall-supervision/fixture-" + strconv.Itoa(item.mode))
		data := launch(item.code)
		if item.code == 0 {
			facts, err := Decode(data)
			if err != nil || facts.Scanned != 0 || len(facts.Counters) != 0 {
				t.Fatal("closed-output descendant fixture", err)
			}
		}
	}
	normal() // Explicit controlled restart after independently resolved cleanup.
	t.Log("RULE-SUPERVISION-01 static fixed launcher and exact native counters matched")
	t.Log("RULE-SUPERVISION-02 EOF and retained-output stalls killed and reaped without facts")
	t.Log("RULE-SUPERVISION-03 overflow, failed exit and malformed frame refused without facts")
	t.Log("RULE-SUPERVISION-04 closed-output descendant and capped fork group resolved before facts")
	t.Log("RULE-SUPERVISION-05 independent UID cleanup, ownership release and controlled restart passed")
}
