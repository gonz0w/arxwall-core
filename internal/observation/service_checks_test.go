// SPDX-License-Identifier: BSD-3-Clause
package observation

import (
	"context"
	"errors"
	"github.com/gonz0w/arxwall-core/internal/inventory"
	"github.com/gonz0w/arxwall-core/internal/ntpdstatus"
	"github.com/gonz0w/arxwall-core/internal/platform/openbsd"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestServiceCheckFailureMappingAndValidFalse(t *testing.T) {
	for _, test := range []struct {
		err    error
		status inventory.Status
	}{
		{nil, inventory.Ready}, {context.Canceled, inventory.Canceled}, {context.DeadlineExceeded, inventory.Timeout},
		{ntpdstatus.ErrPeer, inventory.PermissionDenied}, {openbsd.ErrUnavailable, inventory.Unsupported},
		{ntpdstatus.ErrFrame, inventory.Malformed}, {ntpdstatus.ErrLimit, inventory.LimitExceeded},
		{ntpdstatus.ErrBusy, inventory.NativeError}, {ntpdstatus.ErrTransport, inventory.NativeError},
	} {
		s := readServiceCheck(context.Background(), func(context.Context) (bool, error) { return false, test.err })
		if s.Status != test.status || (s.Facts != nil) != (test.err == nil) || s.Completed.Before(s.Started) {
			t.Fatal(s)
		}
		if s.Facts != nil && s.Facts.Synchronized {
			t.Fatal("valid unsynchronized report changed")
		}
	}
}
func TestServiceCheckCacheOwnershipFreshnessFailuresAndExpiry(t *testing.T) {
	for _, synced := range []bool{false, true} {
		c := cacheFor(t, nil)
		at := time.Now()
		now := at
		c.now = func() time.Time { return now }
		s := fixture(at)
		s.ServiceChecks = success(inventory.ServiceCheck{Synchronized: synced}, at)
		c.publish(s, at, at)
		first := read(t, c, ID{})
		s.ServiceChecks.Facts.Synchronized = !synced
		first.ServiceChecks.Facts.Synchronized = !synced
		if read(t, c, first.ID).ServiceChecks.Facts.Synchronized != synced {
			t.Fatal("fact ownership")
		}
		for _, advance := range []time.Duration{-1, freshFor, freshFor + 1} {
			now = at.Add(advance)
			want := Stale
			if advance == freshFor {
				want = Ready
			}
			if read(t, c, first.ID).ServiceChecks.State != want {
				t.Fatal("freshness boundary")
			}
		}
		for _, status := range []inventory.Status{inventory.PermissionDenied, inventory.Timeout, inventory.Malformed, inventory.LimitExceeded, inventory.NativeError, inventory.Unsupported, inventory.NotCollected, inventory.Canceled} {
			now = now.Add(time.Second)
			s = fixture(now)
			s.ServiceChecks = failedSection[inventory.ServiceCheck](status, now, now)
			c.publish(s, now, now)
			v := read(t, c, ID{})
			if v.ServiceChecks.State != Stale || v.ServiceChecks.LatestStatus != status || v.ServiceChecks.Facts.Synchronized != synced || v.ServiceChecks.FactsCompleted != at || v.OS.State != Ready {
				t.Fatal("stale retention or isolation")
			}
		}
		if _, err := c.Read(first.ID); !errors.Is(err, ErrExpired) {
			t.Fatal("expiry")
		}
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				for range 20 {
					v := read(t, c, ID{})
					v.ServiceChecks.Facts.Synchronized = !synced
				}
			})
		}
		wg.Wait()
		if read(t, c, ID{}).ServiceChecks.Facts.Synchronized != synced {
			t.Fatal("concurrent ownership")
		}
	}
	c := cacheFor(t, nil)
	at := time.Now()
	s := fixture(at)
	s.ServiceChecks = failedSection[inventory.ServiceCheck](inventory.Timeout, at, at)
	c.publish(s, at, at)
	if v := read(t, c, ID{}); v.ServiceChecks.Facts != nil || v.ServiceChecks.State != Missing {
		t.Fatal("first failure invented false")
	}
}
func TestServiceCheckRunsFirstAndFailureDoesNotAbortInventory(t *testing.T) {
	var stage atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := cacheFor(t, func(context.Context) inventory.Snapshot {
		if !stage.CompareAndSwap(1, 2) {
			t.Error("inventory preceded check")
		}
		cancel()
		return fixture(time.Now())
	})
	c.checks = func(context.Context) inventory.Section[inventory.ServiceCheck] {
		if !stage.CompareAndSwap(0, 1) {
			t.Error("overlap")
		}
		now := time.Now()
		return failedSection[inventory.ServiceCheck](inventory.NativeError, now, now)
	}
	_ = c.runLoop(ctx, nil)
	if stage.Load() != 2 || read(t, c, ID{}).ServiceChecks.LatestStatus != inventory.Canceled {
		t.Fatal("order/cancellation")
	}
}
func TestExpiredHealthBudgetDoesNotStartLaterSources(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	c := cacheFor(t, func(context.Context) inventory.Snapshot {
		t.Error("inventory started after deadline")
		return inventory.Snapshot{}
	})
	c.pf = func(context.Context) inventory.Section[inventory.PFStatus] {
		t.Error("PF started after deadline")
		return inventory.Section[inventory.PFStatus]{}
	}
	c.rules = func(context.Context) inventory.Section[openbsd.PFRules] {
		t.Error("rules started after deadline")
		return inventory.Section[openbsd.PFRules]{}
	}
	c.checks = func(ctx context.Context) inventory.Section[inventory.ServiceCheck] {
		start := time.Now()
		<-ctx.Done()
		s := success(inventory.ServiceCheck{Synchronized: true}, time.Now())
		s.Started = start
		return s
	}
	_ = c.runLoop(ctx, nil)
	v := read(t, c, ID{})
	if v.ServiceChecks.LatestStatus != inventory.Timeout || v.ServiceChecks.Facts != nil || v.OS.LatestStatus != inventory.Timeout || v.PF.LatestStatus != inventory.Timeout || v.PFRules.LatestStatus != inventory.Timeout {
		t.Fatal("late/expired facts survived")
	}
}

func TestEndpointOwnershipAndStaleRetention(t *testing.T) {
	c := cacheFor(t, nil)
	at := time.Now()
	c.now = func() time.Time { return at.Add(time.Second) }
	s := fixture(at)
	var facts inventory.EndpointFacts
	copy(facts[:], "???????11??")
	s.Endpoints = success(facts, at)
	c.publish(s, at, at)
	v := read(t, c, ID{})
	v.Endpoints.Facts[7] = '0'
	s.Endpoints.Facts[7] = '0'
	if read(t, c, v.ID).Endpoints.Facts[7] != '1' {
		t.Fatal("shared facts")
	}
	next := at.Add(time.Second)
	s.Endpoints = failedSection[inventory.EndpointFacts](inventory.Timeout, next, next)
	c.publish(s, next, next)
	got := read(t, c, ID{}).Endpoints
	if got.State != Stale || got.LatestStatus != inventory.Timeout || !got.FactsCompleted.Equal(at) || *got.Facts != facts {
		t.Fatal("lost stale evidence")
	}
}

// NTP-09: the two sections share a generation, but each has its own last
// successful interval. Alternate faults so neither can borrow the other's time.
func TestServiceEvidenceIndependentIntervals(t *testing.T) {
	c := cacheFor(t, nil)
	start := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	now := start
	c.now = func() time.Time { return now }
	publish := func(at time.Time, clock, endpoints inventory.Status, synced bool, frame string) View {
		t.Helper()
		s := fixture(at)
		s.ServiceChecks = inventory.Section[inventory.ServiceCheck]{
			Status: clock, Started: at, Completed: at.Add(time.Second),
		}
		if clock == inventory.Ready {
			s.ServiceChecks.Facts = &inventory.ServiceCheck{Synchronized: synced}
		}
		s.Endpoints = inventory.Section[inventory.EndpointFacts]{
			Status: endpoints, Started: at.Add(2 * time.Second), Completed: at.Add(3 * time.Second),
		}
		if endpoints == inventory.Ready {
			var facts inventory.EndpointFacts
			copy(facts[:], frame)
			s.Endpoints.Facts = &facts
		}
		now = at.Add(3 * time.Second)
		c.publish(s, at, now)
		return read(t, c, ID{})
	}

	first := publish(start, inventory.Ready, inventory.Ready, false, "???????0???")
	if first.ServiceChecks.State != Ready || first.Endpoints.State != Ready {
		t.Fatal("initial service evidence unavailable")
	}
	second := publish(start.Add(10*time.Second), inventory.NativeError, inventory.Ready, false, "???????11??")
	third := publish(start.Add(20*time.Second), inventory.Ready, inventory.Timeout, true, "")
	// Read the pinned generation again after clock recovery.
	pinned := read(t, c, second.ID)
	clock := pinned.ServiceChecks
	if clock.State != Stale || clock.LatestStatus != inventory.NativeError ||
		clock.Facts == nil || clock.Facts.Synchronized ||
		clock.FactsStarted != start || clock.FactsCompleted != start.Add(time.Second) ||
		clock.AttemptStarted != start.Add(10*time.Second) || clock.AttemptCompleted != start.Add(11*time.Second) {
		t.Fatalf("clock fault changed the last report or its interval: %+v", clock)
	}
	if pinned.Endpoints.State != Ready || pinned.Endpoints.Facts == nil || string(pinned.Endpoints.Facts[:]) != "???????11??" {
		t.Fatal("clock failure prevented the new endpoint sample")
	}
	endpoints := third.Endpoints
	if endpoints.State != Stale || endpoints.LatestStatus != inventory.Timeout ||
		endpoints.Facts == nil || *endpoints.Facts != *pinned.Endpoints.Facts ||
		endpoints.FactsStarted != start.Add(12*time.Second) || endpoints.FactsCompleted != start.Add(13*time.Second) ||
		endpoints.AttemptStarted != start.Add(22*time.Second) || endpoints.AttemptCompleted != start.Add(23*time.Second) {
		t.Fatalf("endpoint timeout changed the previous sample or its interval: %+v", endpoints)
	}
	if got := third.ServiceChecks; got.State != Ready || got.Facts == nil || !got.Facts.Synchronized ||
		got.FactsStarted != start.Add(20*time.Second) || got.FactsCompleted != start.Add(21*time.Second) {
		t.Fatalf("clock recovery lost during endpoint failure: %+v", got)
	}
}
