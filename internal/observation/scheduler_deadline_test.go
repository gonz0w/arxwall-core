// SPDX-License-Identifier: BSD-3-Clause
package observation

import (
	"context"
	"testing"
	"time"

	"github.com/gonz0w/arxwall-core/internal/inventory"
	"github.com/gonz0w/arxwall-core/internal/platform/openbsd"
)

func TestSchedulerDeadlineBeforeFirstHealthCheck(t *testing.T) {
	// The scheduler clock has reached the earlier parent deadline, but the
	// real context timer has not delivered cancellation yet.
	cutoff := time.Now().Add(deadline / 2)
	ctx, cancel := context.WithDeadline(context.Background(), cutoff)
	defer cancel()
	c := cacheFor(t, func(context.Context) inventory.Snapshot {
		t.Error("inventory started at cutoff")
		return fixture(cutoff)
	})
	c.now = func() time.Time { return cutoff }
	c.checks = func(context.Context) inventory.Section[inventory.ServiceCheck] {
		t.Error("health check started at cutoff")
		return success(inventory.ServiceCheck{Synchronized: true}, cutoff)
	}
	v := runDeadlineGeneration(t, c, ctx, cancel)
	if v.ServiceChecks.LatestStatus != inventory.Timeout || v.ServiceChecks.Facts != nil ||
		v.OS.LatestStatus != inventory.Timeout || v.Endpoints.LatestStatus != inventory.Timeout {
		t.Fatal("expired generation must report timeout without a clock report")
	}
	if v.PF.LatestStatus != inventory.NotCollected || v.PFRules.LatestStatus != inventory.NotCollected {
		t.Fatal("unconfigured sources must remain not-collected")
	}
}

func TestUnconfiguredSourcesAfterDeadline(t *testing.T) {
	cutoff := time.Now().Add(deadline / 2)
	ctx, cancel := context.WithDeadline(context.Background(), cutoff)
	defer cancel()
	c := cacheFor(t, func(context.Context) inventory.Snapshot {
		t.Error("inventory started past cutoff")
		return inventory.Snapshot{}
	})
	c.now = func() time.Time { return cutoff.Add(time.Nanosecond) }
	v := runDeadlineGeneration(t, c, ctx, cancel)
	if v.OS.LatestStatus != inventory.Timeout || v.Endpoints.LatestStatus != inventory.Timeout {
		t.Fatal("skipped configured sources must time out")
	}
	if v.ServiceChecks.LatestStatus != inventory.NotCollected || v.PF.LatestStatus != inventory.NotCollected ||
		v.PFRules.LatestStatus != inventory.NotCollected {
		t.Fatalf("unconfigured health, PF and rules: %s, %s, %s",
			v.ServiceChecks.LatestStatus, v.PF.LatestStatus, v.PFRules.LatestStatus)
	}
}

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
	v := runDeadlineGeneration(t, c, ctx, cancel)
	if v.ServiceChecks.State != Ready || v.ServiceChecks.Facts == nil || !v.ServiceChecks.Facts.Synchronized {
		t.Fatal("lost completed clock report")
	}
	if v.OS.LatestStatus != inventory.Timeout || v.Endpoints.LatestStatus != inventory.Timeout ||
		v.PF.LatestStatus != inventory.Timeout || v.PFRules.LatestStatus != inventory.Timeout {
		t.Fatal("skipped sections must record timeouts")
	}
}

func runDeadlineGeneration(t *testing.T, c *Cache, ctx context.Context, cancel context.CancelFunc) View {
	t.Helper()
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
	return read(t, c, ID{})
}
