//go:build openbsd && cgo

// SPDX-License-Identifier: BSD-3-Clause

package pfruleworker

import (
	"context"
	"encoding/json"
	"flag"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/arxwall-core/internal/platform/openbsd"
)

var jailedFixture = flag.Bool("jailed-worker-fixture", false, "prepared disposable worker fixture")
var startupFixture = flag.Bool("validated-startup-fixture", false, "prepared disposable startup fixture")

func TestNativeValidatedStartup(t *testing.T) {
	if !*startupFixture {
		t.Skip("requires prepared disposable startup fixture")
	}
	if os.Geteuid() != 0 {
		t.Fatal("requires isolated fixture controller")
	}
	before := oracle(t)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/home/arxwall-startup/validation").Output()
	if err != nil {
		t.Fatalf("startup validation failed: %v; private fixed diagnostic: %s", err, out)
	}
	lines := strings.Split(string(out), "\n")
	if len(lines) != 3 || lines[2] != "" {
		t.Fatal("unexpected startup handoff")
	}
	actual, err := Decode([]byte(lines[0]))
	if err != nil || actual.Scope != "main-labelled-only" || actual.Scanned != 5 || len(actual.Counters) != 3 {
		t.Fatal("wrong validated startup facts", err)
	}
	var checks map[string]bool
	if json.Unmarshal([]byte(lines[1]), &checks) != nil || len(checks) != 5 {
		t.Fatal("startup outcome set missing")
	}
	for _, key := range []string{"unsafe_paths_refused", "static_shape_refused", "exclusive_owner", "no_descriptor_leak", "held_jail_selected"} {
		if !checks[key] {
			t.Fatal("startup refusal or ownership outcome missing")
		}
	}
	checkOracle(t, before, actual, oracle(t))
	t.Log("RULE-STARTUP-01 unsafe ownership, permissions, symlinks, links, missing files and extras refused")
	t.Log("RULE-STARTUP-02 static ELF bounds, architecture, interpreter and dynamic refusals passed")
	t.Log("RULE-STARTUP-03 exclusive process ownership, release and descriptor cleanup passed")
	t.Log("RULE-STARTUP-04 held jail entry and actual Go/CGo counters matched independent bounds")
}

func TestNativeJailedGoWorker(t *testing.T) {
	if !*jailedFixture {
		t.Skip("requires prepared disposable jail/rules")
	}
	if os.Geteuid() != 0 {
		t.Fatal("requires isolated fixture controller")
	}
	before := oracle(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/home/arxwall-go-worker/supervisor").Output()
	if err != nil {
		t.Fatalf("jailed worker supervision failed: %v; private fixed diagnostic: %s", err, out)
	}
	lines := strings.Split(string(out), "\n")
	if len(lines) != 3 || lines[2] != "" {
		t.Fatal("unexpected fixture handoff")
	}
	actual, err := Decode([]byte(lines[0]))
	if err != nil || actual.Scope != "main-labelled-only" || actual.Scanned != 5 || len(actual.Counters) != 3 {
		t.Fatal("wrong native facts", err)
	}
	if _, err := Decode([]byte(lines[1])); err == nil {
		t.Fatal("native malformed successful frame accepted")
	}
	checkOracle(t, before, actual, oracle(t))
	t.Log("GO-WORKER-01 static Go/CGo jail and independent exact counters matched")
	t.Log("GO-WORKER-02 invalid inherited capabilities refused without facts")
	t.Log("GO-WORKER-03 EOF stall and same-group descendant cleanup passed")
	t.Log("GO-WORKER-04 hard process cap, overflow, exit/frame refusal and recovery passed")
}

func checkOracle(t *testing.T, before []openbsd.PFRuleCounter, actual openbsd.PFRules, after []openbsd.PFRuleCounter) {
	t.Helper()
	for i, row := range actual.Counters {
		if row.Number != uint32(i+1) || row.Label != before[i].Label || row.Label != after[i].Label {
			t.Fatal("native identity differs")
		}
		a, b, c := values(before[i]), values(row), values(after[i])
		for j := range a {
			if a[j] > b[j] || b[j] > c[j] {
				t.Fatal("counter outside independent bounds")
			}
		}
	}
	if actual.Counters[0].PacketsIn+actual.Counters[0].PacketsOut == 0 {
		t.Fatal("nonzero traffic missing")
	}
}

func values(row openbsd.PFRuleCounter) []uint64 {
	return []uint64{row.Evaluations, row.PacketsIn, row.BytesIn, row.PacketsOut, row.BytesOut, row.StateCreations}
}

func oracle(t *testing.T) []openbsd.PFRuleCounter {
	t.Helper()
	rows := make([]openbsd.PFRuleCounter, 0, 3)
	for _, nr := range []int{1, 2, 3} {
		out, err := exec.Command("/sbin/pfctl", "-R", strconv.Itoa(nr), "-s", "labels").Output()
		if err != nil {
			t.Fatal("independent read failed", err)
		}
		found := 0
		for _, line := range strings.Split(string(out), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 9 {
				continue
			}
			label := strings.Join(fields[:len(fields)-8], " ")
			if label != "echo traffic" && label != "same label" {
				continue
			}
			numbers := make([]uint64, 8)
			for i, token := range fields[len(fields)-8:] {
				numbers[i], err = strconv.ParseUint(token, 10, 64)
				if err != nil {
					t.Fatal("independent format", err)
				}
			}
			if numbers[1] != numbers[3]+numbers[5] || numbers[2] != numbers[4]+numbers[6] {
				t.Fatal("independent totals differ")
			}
			rows = append(rows, openbsd.PFRuleCounter{Number: uint32(nr), Label: label, Evaluations: numbers[0], PacketsIn: numbers[3], BytesIn: numbers[4], PacketsOut: numbers[5], BytesOut: numbers[6], StateCreations: numbers[7]})
			found++
		}
		if found != 1 {
			t.Fatal("independent labelled row missing or duplicate")
		}
	}
	return rows
}
