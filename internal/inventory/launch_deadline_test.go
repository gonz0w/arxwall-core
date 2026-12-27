// SPDX-License-Identifier: BSD-3-Clause
//go:build cgo && (openbsd || darwin || linux)

package inventory

import (
	"context"
	"testing"
	"time"
)

// The deadline can pass before the parent timer delivers cancellation.
type pendingDeadline struct {
	context.Context
	cutoff time.Time
}

func (p pendingDeadline) Deadline() (time.Time, bool) { return p.cutoff, true }

func TestExpiredBudgetDoesNotLaunchCommand(t *testing.T) {
	for _, tc := range []struct {
		name   string
		parent context.Context
		budget time.Duration
	}{
		{"local", context.Background(), 0},
		{"parent timer pending", pendingDeadline{context.Background(), time.Unix(1, 0)}, time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			op := command{"/bin/sh", []string{"-c", "printf fact"}}
			r, facts := executeOwned(tc.parent, op, tc.budget, 128, nil, nil)
			if r.status != Timeout || r.stdout != nil || facts.pid != 0 || facts.signaled || facts.reaped {
				t.Fatalf("expired launch: result %+v, cleanup %+v", r, facts)
			}
		})
	}
}

func TestCommandFinishesAfterDeadlineBeforeTimerDelivery(t *testing.T) {
	// Report an earlier deadline while holding cancellation back. The outer
	// timer bounds a broken fixture but must not cause the observed timeout.
	watchdog, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	parent := pendingDeadline{watchdog, time.Now().Add(500 * time.Millisecond)}
	op := command{"/bin/sh", []string{"-c", "sleep 1 && printf fact"}}
	r, facts := executeOwned(parent, op, 3*time.Second, 128, nil, nil)
	if facts.pid <= 1 || !facts.signaled || !facts.reaped || facts.waitErr != nil {
		t.Fatalf("expected a successful child exit and cleanup: %+v", facts)
	}
	assertTerminalAbsence(t, facts.pid)
	if parent.Err() != nil || time.Now().Before(parent.cutoff) {
		t.Fatal("fixture did not finish between deadline and cancellation")
	}
	if r.status != Timeout || r.stdout != nil {
		t.Fatalf("late command returned %+v", r)
	}
}
