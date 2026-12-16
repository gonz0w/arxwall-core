// SPDX-License-Identifier: BSD-3-Clause
package commands

import (
	"context"
	"testing"
	"time"
)

func TestCommissionedWorkerModes(t *testing.T) {
	for mode, want := range map[string]string{
		"supervise-planning": "planning-worker",
		"supervise-changes":  "changes-worker",
		"serve-changes":      "",
		"changes-worker":     "",
		"planning-worker":    "",
		"supervise":          "",
	} {
		if got := supervisedWorker(mode); got != want {
			t.Fatalf("%s started %q, want %q", mode, got, want)
		}
	}
}

func TestPlanningRestartBudget(t *testing.T) {
	var attempts int
	var delays []time.Duration
	err := runPlanningSupervisor(context.Background(), func() time.Duration { attempts++; return time.Second }, func(d time.Duration) { delays = append(delays, d) })
	if err == nil || attempts != 4 || len(delays) != 3 || delays[0] != time.Second || delays[1] != 2*time.Second || delays[2] != 4*time.Second {
		t.Fatalf("unexpected restart sequence %d %v %v", attempts, delays, err)
	}
}

func TestPlanningStableRunAndStop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var starts int
	err := runPlanningSupervisor(ctx, func() time.Duration {
		starts++
		if starts == 4 {
			return time.Minute
		}
		return time.Second
	}, func(d time.Duration) {
		if starts == 4 {
			if d != time.Second {
				t.Fatal("stable run failed to reset budget")
			}
			cancel()
		}
	})
	if err != nil || starts != 4 {
		t.Fatal("stop during backoff restarted the worker", starts, err)
	}
	starts = 0
	if runPlanningSupervisor(ctx, func() time.Duration { starts++; return 0 }, func(time.Duration) {}) != nil || starts != 0 {
		t.Fatal("cancelled start")
	}
}

func TestPlanningStopWhileRunning(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	err := runPlanningSupervisor(ctx, func() time.Duration { cancel(); return 0 }, func(time.Duration) { t.Fatal("restart on stop") })
	if err != nil {
		t.Fatal(err)
	}
}
