// SPDX-License-Identifier: BSD-3-Clause
package commands

import (
	"context"
	"errors"
	"time"
)

// A supervisor always restarts the same fixed role. The presence of another
// credential on disk never changes the planning reader's authority.
func supervisedWorker(mode string) string {
	switch mode {
	case "supervise-planning":
		return "planning-worker"
	case "supervise-changes":
		return "changes-worker"
	default:
		return ""
	}
}

// Unexpected exits consume the budget even when the child exited with
// status zero. Only an operator stop or a stable run resets the sequence.
func runPlanningSupervisor(ctx context.Context, run func() time.Duration, pause func(time.Duration)) error {
	failures := 0
	for ctx.Err() == nil {
		elapsed := run()
		if ctx.Err() != nil {
			break
		}
		if elapsed >= time.Minute {
			failures = 0
		}
		if failures == 3 {
			return errors.New("planning worker restart limit reached")
		}
		pause(time.Second << failures)
		failures++
	}
	return nil
}
