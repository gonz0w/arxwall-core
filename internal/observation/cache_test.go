// SPDX-License-Identifier: BSD-3-Clause
package observation

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gonz0w/arxwall-core/internal/inventory"
)

func cacheFor(t *testing.T, collect source) *Cache {
	t.Helper()
	c, err := newCache(collect)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
func success[T any](facts T, at time.Time) inventory.Section[T] {
	return inventory.Section[T]{Status: inventory.Ready, Started: at, Completed: at, Facts: &facts}
}
func fixture(at time.Time) inventory.Snapshot {
	mtu, locked := uint32(1500), true
	return inventory.Snapshot{
		OS:         success(inventory.OS{Name: "OpenBSD", Release: "7.9", Architecture: "amd64"}, at),
		Interfaces: success([]inventory.Interface{{Name: "em0", Index: 1, MTU: &mtu, Addresses: []inventory.Address{{IP: "192.0.2.1", PrefixLength: 24}}}}, at),
		Counters:   success([]inventory.Counter{{Name: "em0", MTU: 1500, ReceivedBytes: 1<<63 + 1, SentBytes: 10}}, at),
		IPv4Routes: success([]inventory.Route{{Destination: "0.0.0.0/0", Gateway: "192.0.2.254", Interface: "em0", MTU: &mtu, MTULocked: &locked}}, at),
		IPv6Routes: success([]inventory.Route{}, at),
	}
}
func waitFor(t *testing.T, predicate func() bool) {
	t.Helper()
	limit := time.Now().Add(2 * time.Second)
	for !predicate() {
		if time.Now().After(limit) {
			t.Fatal("timed out waiting for scheduler")
		}
		runtime.Gosched()
	}
}
func read(t *testing.T, c *Cache, id ID) View {
	t.Helper()
	v, err := c.Read(id)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestIsolationFreshnessAndPartialFailure(t *testing.T) {
	c := cacheFor(t, nil)
	at := time.Now()
	now := at
	c.now = func() time.Time { return now }
	snapshot := fixture(at)
	c.publish(snapshot, at, at)
	first := read(t, c, ID{})
	if first.Interfaces.State != Ready || first.IPv6Routes.Facts == nil || len(*first.IPv6Routes.Facts) != 0 {
		t.Fatal("success/empty table lost")
	}
	now = at.Add(-time.Second)
	if read(t, c, first.ID).OS.State != Stale {
		t.Fatal("future-clock facts treated as current")
	}
	now = at
	(*snapshot.Interfaces.Facts)[0].Addresses[0].IP = "source mutated"
	*(*snapshot.Interfaces.Facts)[0].MTU = 1
	(*snapshot.IPv4Routes.Facts)[0].MTULocked = nil
	(*first.Interfaces.Facts)[0].Addresses[0].IP = "reader mutated"
	*(*first.IPv4Routes.Facts)[0].MTU = 2
	*(*first.IPv4Routes.Facts)[0].MTULocked = false
	first.OS.Facts.Release = "changed"
	again := read(t, c, first.ID)
	if (*again.Interfaces.Facts)[0].Addresses[0].IP != "192.0.2.1" || *(*again.Interfaces.Facts)[0].MTU != 1500 || *(*again.IPv4Routes.Facts)[0].MTU != 1500 || !*(*again.IPv4Routes.Facts)[0].MTULocked || again.OS.Facts.Release != "7.9" {
		t.Fatal("shared mutable data")
	}
	now = at.Add(freshFor + time.Nanosecond)
	aged := read(t, c, first.ID)
	if aged.ID != first.ID || aged.Interfaces.State != Stale || aged.Interfaces.LatestStatus != inventory.Ready || aged.Interfaces.FactsCompleted != at {
		t.Fatal("aging mutated identity or timestamps")
	}
	at2 := now
	partial := fixture(at2)
	partial.Counters = failedSection[[]inventory.Counter](inventory.Timeout, at2, at2)
	c.publish(partial, at2, at2)
	v := read(t, c, ID{})
	if v.Interfaces.State != Ready || v.Counters.State != Stale || v.Counters.LatestStatus != inventory.Timeout || v.Counters.AttemptCompleted != at2 || v.Counters.FactsCompleted != at || (*v.Counters.Facts)[0].ReceivedBytes != 1<<63+1 {
		t.Fatal("partial failure fabricated or hid old facts")
	}
	if read(t, c, first.ID).Counters.LatestStatus != inventory.Ready {
		t.Fatal("old generation changed")
	}
}

func TestMissingBoundsAndInvalidMetadata(t *testing.T) {
	c := cacheFor(t, nil)
	at := time.Now()
	s := failedSnapshot(inventory.PermissionDenied, at, at)
	s.Counters.Facts = &[]inventory.Counter{{Name: "must be discarded"}}
	c.publish(s, at, at)
	v := read(t, c, ID{})
	if v.Counters.Facts != nil || v.Counters.State != Missing || v.Counters.LatestStatus != inventory.PermissionDenied {
		t.Fatal("missing became zero/ready")
	}
	cases := []struct {
		name   string
		mutate func(*inventory.Snapshot)
	}{
		{"interfaces", func(s *inventory.Snapshot) { values := make([]inventory.Interface, 129); s.Interfaces.Facts = &values }},
		{"addresses", func(s *inventory.Snapshot) { (*s.Interfaces.Facts)[0].Addresses = make([]inventory.Address, 1025) }},
		{"counters", func(s *inventory.Snapshot) { values := make([]inventory.Counter, 129); s.Counters.Facts = &values }},
		{"routes", func(s *inventory.Snapshot) { values := make([]inventory.Route, 4097); s.IPv4Routes.Facts = &values }},
		{"strings", func(s *inventory.Snapshot) { s.OS.Facts.Name = strings.Repeat("x", 257) }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			c := cacheFor(t, nil)
			s := fixture(at)
			test.mutate(&s)
			c.publish(s, at, at)
			v := read(t, c, ID{})
			statuses := []inventory.Status{v.OS.LatestStatus, v.Interfaces.LatestStatus, v.Counters.LatestStatus, v.IPv4Routes.LatestStatus}
			found := false
			for _, status := range statuses {
				found = found || status == inventory.LimitExceeded
			}
			if !found {
				t.Fatal("allocation bound missed")
			}
		})
	}
	for _, mutate := range []func(*inventory.Snapshot){
		func(s *inventory.Snapshot) { s.OS.Started = at.Add(-time.Second) },
		func(s *inventory.Snapshot) { s.OS.Completed = at.Add(time.Second) },
		func(s *inventory.Snapshot) { s.OS.Status = "unknown" },
		func(s *inventory.Snapshot) { s.OS.Facts = nil },
		func(s *inventory.Snapshot) { s.RoutingTable = 1 },
	} {
		s := fixture(at)
		mutate(&s)
		c.publish(s, at, at)
		v := read(t, c, ID{})
		if v.OS.LatestStatus != inventory.Malformed || v.OS.Facts != nil {
			t.Fatal("invalid result accepted")
		}
	}
}

func TestGenerationEvictionAndRestart(t *testing.T) {
	c := cacheFor(t, nil)
	if _, err := c.Read(ID{}); !errors.Is(err, ErrPending) {
		t.Fatal(err)
	}
	if c.Refresh() != Stopped {
		t.Fatal("refresh before scheduler")
	}
	at := time.Now()
	c.publish(fixture(at), at, at)
	id := read(t, c, ID{}).ID
	for n := 0; n < retained; n++ {
		c.publish(fixture(at), at, at)
	}
	if _, err := c.Read(id); !errors.Is(err, ErrExpired) {
		t.Fatal("old generation retained", err)
	}
	if len(c.generations) != retained {
		t.Fatal("unbounded generations")
	}
	other := cacheFor(t, nil)
	if other.epoch == c.epoch {
		t.Fatal("same restart context")
	}
	if _, err := other.Read(id); !errors.Is(err, ErrExpired) {
		t.Fatal("old context accepted", err)
	}
	if _, err := other.Read(ID{}); !errors.Is(err, ErrPending) {
		t.Fatal("restart carried facts", err)
	}
}

func TestSchedulerCoalescesAndServesWhileCollecting(t *testing.T) {
	entered := make(chan struct{}, 8)
	permit := make(chan struct{})
	var active, maximum, calls atomic.Int32
	c := cacheFor(t, func(ctx context.Context) inventory.Snapshot {
		n := active.Add(1)
		if n > maximum.Load() {
			maximum.Store(n)
		}
		calls.Add(1)
		entered <- struct{}{}
		select {
		case <-permit:
		case <-ctx.Done():
		}
		active.Add(-1)
		return fixture(time.Now())
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ticks := make(chan time.Time, 1)
	done := make(chan error, 1)
	go func() { done <- c.runLoop(ctx, ticks) }()
	<-entered
	if v, err := c.Read(ID{}); !errors.Is(err, ErrPending) || !v.Collecting {
		t.Fatal("startup pending", v, err)
	}
	var wg sync.WaitGroup
	for n := 0; n < 200; n++ {
		wg.Go(func() {
			if c.Refresh() != Coalesced {
				t.Error("active refresh scheduled another collection")
			}
		})
	}
	wg.Wait()
	permit <- struct{}{}
	waitFor(t, func() bool { v, e := c.Read(ID{}); return e == nil && !v.Collecting })
	first := read(t, c, ID{})
	if calls.Load() != 1 {
		t.Fatal("refresh flood caused extra collection")
	}
	if c.Refresh() != Scheduled {
		t.Fatal("idle refresh not scheduled")
	}
	<-entered
	for n := 0; n < 50; n++ {
		v := read(t, c, first.ID)
		if !v.Collecting || v.ID != first.ID || v.Interfaces.State != Ready {
			t.Fatal("read blocked/mixed during collection")
		}
	}
	permit <- struct{}{}
	waitFor(t, func() bool { v, e := c.Read(ID{}); return e == nil && v.ID.Sequence == 2 && !v.Collecting })
	ticks <- time.Now()
	<-entered
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	v := read(t, c, ID{})
	if !v.Stopped || v.Collecting || v.OS.LatestStatus != inventory.Canceled || v.OS.State != Stale || c.Refresh() != Stopped || maximum.Load() != 1 {
		t.Fatal("shutdown/overlap failure")
	}
	if err := c.runLoop(context.Background(), ticks); !errors.Is(err, ErrAlreadyRun) {
		t.Fatal("scheduler restarted", err)
	}
}

func TestDeadlineKeepsEarlySectionsAndRejectsLateFacts(t *testing.T) {
	c := cacheFor(t, func(ctx context.Context) inventory.Snapshot {
		early := time.Now()
		s := fixture(early)
		<-ctx.Done()
		s.Counters = success([]inventory.Counter{{Name: "late"}}, time.Now())
		return s
	})
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := c.runLoop(ctx, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	v := read(t, c, ID{})
	if v.OS.State != Ready || v.Counters.State != Missing || v.Counters.LatestStatus != inventory.Timeout || v.Counters.Facts != nil {
		t.Fatal("deadline discarded early data or accepted late facts", v)
	}
}

func TestShutdownDoesNotAbandonUncooperativeSource(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	c := cacheFor(t, func(context.Context) inventory.Snapshot { close(entered); <-release; return fixture(time.Now()) })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.runLoop(ctx, nil) }()
	<-entered
	cancel()
	for n := 0; n < 100; n++ {
		if c.Refresh() != Coalesced {
			t.Fatal("replacement admitted during shutdown")
		}
	}
	select {
	case <-done:
		t.Fatal("worker abandoned")
	default:
	}
	close(release)
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if v := read(t, c, ID{}); v.OS.Facts != nil || v.OS.LatestStatus != inventory.Canceled {
		t.Fatal("late shutdown facts accepted")
	}
}

func TestConcurrentReadersCannotMutateCache(t *testing.T) {
	c := cacheFor(t, nil)
	at := time.Now()
	c.publish(fixture(at), at, at)
	var wg sync.WaitGroup
	for n := 0; n < 32; n++ {
		wg.Go(func() {
			for k := 0; k < 50; k++ {
				v := read(t, c, ID{})
				v.OS.Facts.Name = "changed"
				(*v.Interfaces.Facts)[0].Addresses[0].IP = "changed"
			}
		})
	}
	for n := 0; n < 50; n++ {
		c.publish(fixture(at), at, at)
	}
	wg.Wait()
	if read(t, c, ID{}).OS.Facts.Name != "OpenBSD" {
		t.Fatal("reader changed cache")
	}
}
