// SPDX-License-Identifier: BSD-3-Clause
//go:build cgo && (openbsd || darwin || linux)

package inventory

import (
	"context"
	"testing"
	"time"
)

// The deadline can pass before the parent timer delivers cancellation.
type elapsedLaunchDeadline struct{ context.Context }

func (elapsedLaunchDeadline) Deadline() (time.Time, bool) { return time.Unix(1, 0), true }

func TestExpiredBudgetDoesNotLaunchCommand(t *testing.T) {
	for _, tc := range []struct {
		name   string
		parent context.Context
		budget time.Duration
	}{
		{"local", context.Background(), 0},
		{"parent timer pending", elapsedLaunchDeadline{context.Background()}, time.Second},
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
