// SPDX-License-Identifier: BSD-3-Clause

// Package observation owns the internal inventory scheduler and bounded cache.
// It is not a public wire contract. Reads never execute native operations.
package observation

import (
	"context"
	"crypto/rand"
	"errors"
	"sync"
	"time"

	"github.com/gonz0w/arxwall-core/internal/inventory"
	"github.com/gonz0w/arxwall-core/internal/platform/openbsd"
)

const (
	interval = 10 * time.Second
	deadline = 15 * time.Second
	freshFor = 30 * time.Second
	retained = 8
)

var (
	ErrPending    = errors.New("observation pending")
	ErrExpired    = errors.New("observation generation expired")
	ErrAlreadyRun = errors.New("observation scheduler already run")
)

type ID struct {
	Context  [16]byte
	Sequence uint64
}

type State string

const (
	Ready   State = "ready"
	Stale   State = "stale"
	Missing State = "missing"
)

// Section separates the latest attempt from retained facts. FactsStarted and
// FactsCompleted always describe the successful read that produced those facts.
type Section[T any] struct {
	State                            State
	LatestStatus                     inventory.Status
	AttemptStarted, AttemptCompleted time.Time
	FactsStarted, FactsCompleted     time.Time
	Facts                            *T
}

type View struct {
	Endpoints                Section[inventory.EndpointFacts]
	ID                       ID
	Started, Completed, AsOf time.Time
	Collecting, Stopped      bool // Scheduler health at read time, not generation facts.
	OS                       Section[inventory.OS]
	Interfaces               Section[[]inventory.Interface]
	Counters                 Section[[]inventory.Counter]
	IPv4Routes, IPv6Routes   Section[[]inventory.Route]
	Services                 Section[[]inventory.Service]
	ServiceChecks            Section[inventory.ServiceCheck]
	PF                       Section[inventory.PFStatus]
	PFRules                  Section[openbsd.PFRules]
	RoutingTable             uint32
}

type RefreshResult string

const (
	Scheduled RefreshResult = "scheduled"
	Coalesced RefreshResult = "coalesced"
	Stopped   RefreshResult = "stopped"
)

type source func(context.Context) inventory.Snapshot

type Cache struct {
	mu                       sync.Mutex
	epoch                    [16]byte
	run, stopped, collecting bool
	queue                    chan struct{}
	collect                  source
	pf                       func(context.Context) inventory.Section[inventory.PFStatus]
	rules                    func(context.Context) inventory.Section[openbsd.PFRules]
	checks                   func(context.Context) inventory.Section[inventory.ServiceCheck]
	now                      func() time.Time
	generations              []View
	history                  []trafficFrame
	sequence                 uint64
}

// New creates an empty process-local cache. Run must be called once by its owner.
func New() (*Cache, error) {
	return newCache(inventory.Collect)
}

func newCache(collect source) (*Cache, error) {
	c := &Cache{collect: collect, queue: make(chan struct{}, 1), now: time.Now}
	_, err := rand.Read(c.epoch[:])
	if err != nil {
		return nil, err
	}
	return c, nil
}

// Refresh is bounded and never blocks on collection. Requests during an active
// collection join that collection; they do not schedule another worker.
func (c *Cache) Refresh() RefreshResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.run || c.stopped {
		return Stopped
	}
	if c.collecting {
		return Coalesced
	}
	select {
	case c.queue <- struct{}{}:
		return Scheduled
	default:
		return Coalesced
	}
}

// Run owns the only collector worker. Cancellation waits for the collector to
// return; it never abandons a worker or starts a replacement behind its back.
// The native collector owns subprocess deadlines/cleanup. A source that ignores
// cancellation delays shutdown, but cannot cause overlapping collections.
func (c *Cache) Run(ctx context.Context) error {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	return c.runLoop(ctx, ticker.C)
}

func (c *Cache) runLoop(ctx context.Context, ticks <-chan time.Time) error {
	c.mu.Lock()
	if c.run {
		c.mu.Unlock()
		return ErrAlreadyRun
	}
	c.run, c.collecting = true, true
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.stopped, c.collecting = true, false
		c.mu.Unlock()
	}()
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		started := c.now()
		attempt, cancel := context.WithTimeout(ctx, deadline)
		cutoff, _ := attempt.Deadline()
		// The timer can deliver cancellation after the deadline. Check both
		// before starting each source, even if earlier facts are still valid.
		hasBudget := func() bool {
			return attempt.Err() == nil && c.now().Before(cutoff)
		}
		now := c.now()
		check := failedSection[inventory.ServiceCheck](inventory.NotCollected, now, now)
		if c.checks != nil && hasBudget() {
			check = c.checks(attempt)
		} else if c.checks != nil {
			check.Status = inventory.Timeout
		}
		var snapshot inventory.Snapshot
		if !hasBudget() {
			now = c.now()
			snapshot = failedSnapshot(inventory.Timeout, now, now)
		} else {
			snapshot = c.collect(attempt)
		}
		snapshot.ServiceChecks = check
		if hasBudget() {
			snapshot.Endpoints = inventory.ReadEndpoints(attempt)
		} else {
			now := c.now()
			snapshot.Endpoints = failedSection[inventory.EndpointFacts](inventory.Timeout, now, now)
		}
		if c.pf != nil && hasBudget() {
			snapshot.PF = c.pf(attempt)
		} else {
			now := c.now()
			status := inventory.NotCollected
			if c.pf != nil {
				status = inventory.Timeout
			}
			snapshot.PF = failedSection[inventory.PFStatus](status, now, now)
		}
		if c.rules != nil && hasBudget() {
			snapshot.PFRules = c.rules(attempt)
		} else {
			now := c.now()
			status := inventory.NotCollected
			if c.rules != nil {
				status = inventory.Timeout
			}
			snapshot.PFRules = failedSection[openbsd.PFRules](status, now, now)
		}
		completed := c.now()
		err := attempt.Err()
		cancel()
		// Keep sections completed within the deadline, even if later reads time
		// out. Explicit shutdown discards the in-flight candidate's facts.
		if err == nil || errors.Is(err, context.DeadlineExceeded) {
			snapshot.OS = timedOut(snapshot.OS, cutoff, started, completed)
			snapshot.Interfaces = timedOut(snapshot.Interfaces, cutoff, started, completed)
			snapshot.Counters = timedOut(snapshot.Counters, cutoff, started, completed)
			snapshot.IPv4Routes = timedOut(snapshot.IPv4Routes, cutoff, started, completed)
			snapshot.IPv6Routes = timedOut(snapshot.IPv6Routes, cutoff, started, completed)
			snapshot.Services = timedOut(snapshot.Services, cutoff, started, completed)
			snapshot.Endpoints = timedOut(snapshot.Endpoints, cutoff, started, completed)
			// An unconfigured source has no attempt that can time out.
			if c.checks != nil {
				snapshot.ServiceChecks = timedOut(snapshot.ServiceChecks, cutoff, started, completed)
			}
			if c.pf != nil {
				snapshot.PF = timedOut(snapshot.PF, cutoff, started, completed)
			}
			if c.rules != nil {
				snapshot.PFRules = timedOut(snapshot.PFRules, cutoff, started, completed)
			}
		} else {
			snapshot = failedSnapshot(inventory.Canceled, started, completed)
		}
		c.publish(snapshot, started, completed)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticks:
		case <-c.queue:
		}
		c.mu.Lock()
		// A refresh racing a tick joins the collection selected by that tick.
		select {
		case <-c.queue:
		default:
		}
		c.collecting = true
		c.mu.Unlock()
	}
}

// Read returns an owned copy. A zero ID selects the current generation; callers
// can then use its exact ID for consistent later reads until eviction.
func (c *Cache) Read(id ID) (View, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.readLocked(id)
}

// readLocked shares exact generation selection and freshness projection with
// history reads. The caller holds mu throughout selection and copying.
func (c *Cache) readLocked(id ID) (View, error) {
	if len(c.generations) == 0 {
		if id != (ID{}) {
			return View{}, ErrExpired
		}
		return View{AsOf: c.now(), Collecting: c.collecting, Stopped: c.stopped}, ErrPending
	}
	i := len(c.generations) - 1
	if id != (ID{}) {
		i = -1
		for n := range c.generations {
			if c.generations[n].ID == id {
				i = n
				break
			}
		}
		if i < 0 {
			return View{}, ErrExpired
		}
	}
	v := cloneView(c.generations[i])
	v.AsOf, v.Collecting, v.Stopped = c.now(), c.collecting, c.stopped
	project(&v.OS, v.AsOf)
	project(&v.Interfaces, v.AsOf)
	project(&v.Counters, v.AsOf)
	project(&v.IPv4Routes, v.AsOf)
	project(&v.IPv6Routes, v.AsOf)
	project(&v.Services, v.AsOf)
	project(&v.Endpoints, v.AsOf)
	project(&v.ServiceChecks, v.AsOf)
	project(&v.PF, v.AsOf)
	project(&v.PFRules, v.AsOf)
	return v, nil
}

func project[T any](s *Section[T], now time.Time) {
	s.State = Missing
	if s.Facts != nil {
		s.State = Stale
		if s.LatestStatus == inventory.Ready && !now.Before(s.FactsCompleted) && now.Sub(s.FactsCompleted) <= freshFor {
			s.State = Ready
		}
	}
}

func merge[T any](latest inventory.Section[T], previous Section[T], start, end time.Time, valid func(T) bool) Section[T] {
	if latest.Started.Before(start) || latest.Completed.Before(latest.Started) || latest.Completed.After(end) {
		latest = inventory.Section[T]{Status: inventory.Malformed, Started: start, Completed: end}
	}
	switch latest.Status {
	case inventory.Ready:
		if latest.Facts == nil {
			latest.Status = inventory.Malformed
		} else if !valid(*latest.Facts) {
			latest.Status = inventory.LimitExceeded
		}
	case inventory.Unsupported, inventory.PermissionDenied, inventory.Timeout, inventory.Malformed,
		inventory.LimitExceeded, inventory.NativeError, inventory.Canceled, inventory.NotCollected:
	default:
		latest.Status = inventory.Malformed
	}
	s := Section[T]{LatestStatus: latest.Status, AttemptStarted: latest.Started, AttemptCompleted: latest.Completed,
		Facts: previous.Facts, FactsStarted: previous.FactsStarted, FactsCompleted: previous.FactsCompleted}
	if latest.Status == inventory.Ready {
		s.Facts, s.FactsStarted, s.FactsCompleted = latest.Facts, latest.Started, latest.Completed
	}
	return s
}

func (c *Cache) publish(snapshot inventory.Snapshot, start, end time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	previous := View{}
	if len(c.generations) != 0 {
		previous = c.generations[len(c.generations)-1]
	}
	c.sequence++
	v := View{ID: ID{Context: c.epoch, Sequence: c.sequence}, Started: start, Completed: end}
	if snapshot.RoutingTable != 0 {
		snapshot = failedSnapshot(inventory.Malformed, start, end)
	}
	v.OS = merge(snapshot.OS, previous.OS, start, end, validOS)
	v.Interfaces = merge(snapshot.Interfaces, previous.Interfaces, start, end, validInterfaces)
	v.Counters = merge(snapshot.Counters, previous.Counters, start, end, validCounters)
	v.IPv4Routes = merge(snapshot.IPv4Routes, previous.IPv4Routes, start, end, validRoutes)
	v.IPv6Routes = merge(snapshot.IPv6Routes, previous.IPv6Routes, start, end, validRoutes)
	v.Services = merge(snapshot.Services, previous.Services, start, end, inventory.ValidServices)
	v.Endpoints = merge(snapshot.Endpoints, previous.Endpoints, start, end, inventory.ValidEndpoints)
	v.ServiceChecks = merge(snapshot.ServiceChecks, previous.ServiceChecks, start, end, func(inventory.ServiceCheck) bool { return true })
	v.PF = merge(snapshot.PF, previous.PF, start, end, func(inventory.PFStatus) bool { return true })
	v.PFRules = merge(snapshot.PFRules, previous.PFRules, start, end, validRules)
	// Clone before publishing: neither the source nor a reader owns cached memory.
	v = cloneView(v)
	c.appendTraffic(v)
	if len(c.generations) == retained {
		copy(c.generations, c.generations[1:])
		c.generations = c.generations[:retained-1]
	}
	c.generations = append(c.generations, v)
	c.collecting = false
}

func failedSection[T any](status inventory.Status, start, end time.Time) inventory.Section[T] {
	return inventory.Section[T]{Status: status, Started: start, Completed: end}
}

func timedOut[T any](s inventory.Section[T], cutoff, start, end time.Time) inventory.Section[T] {
	if s.Completed.IsZero() || s.Completed.After(cutoff) {
		return failedSection[T](inventory.Timeout, start, end)
	}
	return s
}

func failedSnapshot(status inventory.Status, start, end time.Time) inventory.Snapshot {
	return inventory.Snapshot{
		OS:            failedSection[inventory.OS](status, start, end),
		Interfaces:    failedSection[[]inventory.Interface](status, start, end),
		Counters:      failedSection[[]inventory.Counter](status, start, end),
		IPv4Routes:    failedSection[[]inventory.Route](status, start, end),
		IPv6Routes:    failedSection[[]inventory.Route](status, start, end),
		Services:      failedSection[[]inventory.Service](status, start, end),
		Endpoints:     failedSection[inventory.EndpointFacts](status, start, end),
		ServiceChecks: failedSection[inventory.ServiceCheck](status, start, end),
		PF:            failedSection[inventory.PFStatus](status, start, end),
		PFRules:       failedSection[openbsd.PFRules](status, start, end),
	}
}
