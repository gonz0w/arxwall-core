//go:build openbsd && cgo

// SPDX-License-Identifier: BSD-3-Clause

package pfhelper

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gonz0w/arxwall-core/internal/platform/openbsd"
)

var ruleFixtureEnabled = flag.Bool("rule-fixture", false, "prepared disposable labelled-rule fixture")

func TestNativePFRuleCounters(t *testing.T) {
	if !*ruleFixtureEnabled {
		t.Skip("requires prepared disposable rules")
	}
	if os.Geteuid() != 0 {
		t.Fatal("requires isolated fixture controller")
	}
	before := independentRuleCounters(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/home/arxwall-helper/launcher", "-test.run=^TestNativePFRulesChild$", "-test.v", "-test.timeout=80s")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("confined reader failed: %v\n%s", err, out)
	}
	after := independentRuleCounters(t)
	var actual openbsd.PFRules
	found := false
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, "rules-facts ") {
			if found || json.Unmarshal([]byte(strings.TrimPrefix(line, "rules-facts ")), &actual) != nil {
				t.Fatal("invalid confined facts")
			}
			found = true
		}
	}
	if !found || actual.Scope != "main-labelled-only" || actual.Scanned != 5 || len(actual.Counters) != 3 {
		t.Fatal("wrong scope/count")
	}
	for i, row := range actual.Counters {
		if row.Number != uint32(i+1) || row.Label != before[i].Label || row.Label != after[i].Label {
			t.Fatal("rule identity differs")
		}
		a, b, c := counterValues(before[i]), counterValues(row), counterValues(after[i])
		for j := range a {
			if a[j] > b[j] || b[j] > c[j] {
				t.Fatal("native counter outside independent before/after bounds")
			}
		}
	}
	if actual.Counters[0].PacketsIn+actual.Counters[0].PacketsOut == 0 || actual.Counters[0].BytesIn+actual.Counters[0].BytesOut == 0 {
		t.Fatal("nonzero traffic fixture missing")
	}
	t.Log("RULE-01 independent numbered counters and scope matched")
	t.Log("RULE-02 repeated confined reads and concurrent close passed")
}

func counterValues(row openbsd.PFRuleCounter) []uint64 {
	return []uint64{row.Evaluations, row.PacketsIn, row.BytesIn, row.PacketsOut, row.BytesOut, row.StateCreations}
}

func independentRuleCounters(t *testing.T) []openbsd.PFRuleCounter {
	t.Helper()
	rows := make([]openbsd.PFRuleCounter, 0, 3)
	for _, nr := range []int{1, 2, 3} {
		out, err := exec.Command("/sbin/pfctl", "-R", strconv.Itoa(nr), "-s", "labels").Output()
		if err != nil {
			t.Fatal("independent rule read failed", err)
		}
		var matches int
		for _, line := range strings.Split(string(out), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 9 {
				continue
			}
			label := strings.Join(fields[:len(fields)-8], " ")
			if label != "echo traffic" && label != "same label" {
				continue
			}
			values := make([]uint64, 8)
			for i, field := range fields[len(fields)-8:] {
				values[i], err = strconv.ParseUint(field, 10, 64)
				if err != nil {
					t.Fatal("independent counter format", err)
				}
			}
			if values[1] != values[3]+values[5] || values[2] != values[4]+values[6] {
				t.Fatal("independent totals differ")
			}
			rows = append(rows, openbsd.PFRuleCounter{Number: uint32(nr), Label: label, Evaluations: values[0], PacketsIn: values[3], BytesIn: values[4], PacketsOut: values[5], BytesOut: values[6], StateCreations: values[7]})
			matches++
		}
		if matches != 1 {
			t.Fatal("independent labelled row missing or duplicate")
		}
	}
	return rows
}

func TestNativePFRulesChild(t *testing.T) {
	if os.Getenv("ARX_HELPER_CHILD") == "" {
		t.Skip("subprocess entry point")
	}
	reader, err := openbsd.OpenPF()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	closing, err := openbsd.OpenPF()
	if err != nil {
		t.Fatal(err)
	}
	if err := openbsd.DropPrivileges(32766, 32766); err != nil {
		t.Fatal(err)
	}
	if err := openbsd.Unveil("/dev/pf", ""); err != nil {
		t.Fatal(err)
	}
	if err := openbsd.LockUnveil(); err != nil {
		t.Fatal(err)
	}
	if err := openbsd.Pledge("stdio unix recvfd pf", nil); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 32 {
				if _, err := closing.ReadRules(); err != nil && !errors.Is(err, openbsd.ErrInvalidInput) {
					t.Error("concurrent owned read", err)
					return
				}
			}
		})
	}
	if err := closing.Close(); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if _, err := closing.ReadRules(); !errors.Is(err, openbsd.ErrInvalidInput) {
		t.Fatal("closed reader remained usable")
	}
	var facts openbsd.PFRules
	for range 1024 {
		facts, err = reader.ReadRules()
		if err != nil {
			t.Fatal("ticket reuse failed", err)
		}
	}
	if _, err := reader.ReadStatus(); err != nil {
		t.Fatal("aggregate read broke after rule reads", err)
	}
	data, err := json.Marshal(facts)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = os.Stdout.WriteString("rules-facts " + string(data) + "\n")
}
