// SPDX-License-Identifier: BSD-3-Clause
package observation

import (
	"context"
	"testing"
	"time"

	"github.com/gonz0w/arxwall-core/internal/inventory"
	"github.com/gonz0w/arxwall-core/internal/platform/openbsd"
)

func TestSchedulerDeadlineBeforeTimerDelivery(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	now := time.Now()
	c := cacheFor(t, func(context.Context) inventory.Snapshot {
		t.Error("inventory started at cutoff")
		return fixture(now)
	})
	c.now = func() time.Time { return now }
	c.checks = func(attempt context.Context) inventory.Section[inventory.ServiceCheck] {
		early := success(inventory.ServiceCheck{Synchronized: true}, now)
		// Advance the scheduler clock without delivering a context cancellation.
		now, _ = attempt.Deadline()
		return early
	}
	c.pf = func(context.Context) inventory.Section[inventory.PFStatus] {
		t.Error("PF started at cutoff")
		return inventory.Section[inventory.PFStatus]{}
	}
	c.rules = func(context.Context) inventory.Section[openbsd.PFRules] {
		t.Error("rules started at cutoff")
		return inventory.Section[openbsd.PFRules]{}
	}
	done := make(chan error, 1)
	go func() { done <- c.runLoop(ctx, nil) }()
	waitFor(t, func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.sequence == 1
	})
	cancel()
	if err := <-done; err != context.Canceled {
		t.Fatal(err)
	}
	v := read(t, c, ID{})
	if v.ServiceChecks.State != Ready || v.ServiceChecks.Facts == nil || !v.ServiceChecks.Facts.Synchronized {
		t.Fatal("lost completed clock report")
	}
	if v.OS.LatestStatus != inventory.Timeout || v.Endpoints.LatestStatus != inventory.Timeout ||
		v.PF.LatestStatus != inventory.Timeout || v.PFRules.LatestStatus != inventory.Timeout {
		t.Fatal("skipped sections must record timeouts")
	}
}
