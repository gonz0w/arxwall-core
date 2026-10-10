// SPDX-License-Identifier: BSD-3-Clause
package observation

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/gonz0w/arxwall-core/internal/inventory"
	"github.com/gonz0w/arxwall-core/internal/pfruleworker"
	"github.com/gonz0w/arxwall-core/internal/platform/openbsd"
)

func ruleFixture() openbsd.PFRules {
	return openbsd.PFRules{Scope: "main-labelled-only", Scanned: 4, Counters: []openbsd.PFRuleCounter{{Number: 1, Label: "same", BytesIn: ^uint64(0)}, {Number: 3, Label: "same"}}}
}
func TestRuleFailureMappingAndValidation(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want inventory.Status
	}{
		{context.Canceled, inventory.Canceled}, {context.DeadlineExceeded, inventory.Timeout},
		{pfruleworker.ErrFrame, inventory.Malformed}, {pfruleworker.ErrWorkerLimit, inventory.LimitExceeded},
		{pfruleworker.ErrPeer, inventory.PermissionDenied}, {pfruleworker.ErrClient, inventory.PermissionDenied},
		{openbsd.ErrUnavailable, inventory.Unsupported}, {pfruleworker.ErrTransport, inventory.NativeError},
	} {
		s := readRules(context.Background(), func(context.Context) (openbsd.PFRules, error) { return ruleFixture(), tc.err })
		if s.Status != tc.want || s.Facts != nil || s.Completed.Before(s.Started) {
			t.Fatal("failure fabricated facts", s.Status)
		}
	}
	for _, bad := range []openbsd.PFRules{{}, {Scope: "anchor", Scanned: 1, Counters: []openbsd.PFRuleCounter{}}, {Scope: "main-labelled-only", Scanned: 0, Counters: []openbsd.PFRuleCounter{{Label: "bad"}}}} {
		s := readRules(context.Background(), func(context.Context) (openbsd.PFRules, error) { return bad, nil })
		if s.Status != inventory.Malformed || s.Facts != nil {
			t.Fatal("invalid facts admitted")
		}
	}
	if _, err := NewWithPFRules(nil, nil); !errors.Is(err, pfruleworker.ErrClient) {
		t.Fatal("nil rules accepted")
	}
	c, err := NewWithPFRules(nil, &pfruleworker.ListenerClient{})
	if err != nil || !c.PFRulesConfigured() || c.PFConfigured() {
		t.Fatal("capabilities coupled")
	}
}
func TestRuleOwnershipFreshnessMissingEmptyAndDeadline(t *testing.T) {
	c := cacheFor(t, nil)
	at := time.Now()
	now := at
	c.now = func() time.Time { return now }
	s := fixture(at)
	s.PFRules = success(ruleFixture(), at)
	c.publish(s, at, at)
	first := read(t, c, ID{})
	if first.PFRules.State != Ready {
		t.Fatal("not ready")
	}
	s.PFRules.Facts.Counters[0].BytesIn = 0
	first.PFRules.Facts.Counters[0].Label = "mutated"
	if v := read(t, c, first.ID); v.PFRules.Facts.Counters[0].BytesIn != ^uint64(0) || v.PFRules.Facts.Counters[0].Label != "same" {
		t.Fatal("row aliases")
	}
	now = at.Add(time.Second)
	s = fixture(now)
	s.PFRules = failedSection[openbsd.PFRules](inventory.NativeError, now, now)
	c.publish(s, now, now)
	v := read(t, c, ID{})
	if v.PFRules.State != Stale || v.PFRules.FactsCompleted != at || v.PFRules.AttemptCompleted != now || v.PFRules.Facts.Counters[0].BytesIn != ^uint64(0) {
		t.Fatal("outage hid retained facts")
	}
	if read(t, c, first.ID).PFRules.LatestStatus != inventory.Ready {
		t.Fatal("old attempt mutated")
	}
	other := cacheFor(t, nil)
	other.now = func() time.Time { return now }
	other.publish(s, now, now)
	if read(t, other, ID{}).PFRules.State != Missing {
		t.Fatal("first failure became zero")
	}
	s.PFRules = success(openbsd.PFRules{Scope: "main-labelled-only", Counters: []openbsd.PFRuleCounter{}}, now)
	other.publish(s, now, now)
	empty := read(t, other, ID{})
	if empty.PFRules.Facts == nil || empty.PFRules.Facts.Counters == nil || len(empty.PFRules.Facts.Counters) != 0 {
		t.Fatal("empty became absent")
	}
	now = now.Add(freshFor + time.Nanosecond)
	if read(t, other, empty.ID).PFRules.State != Stale {
		t.Fatal("facts never age")
	}
	if timedOut(success(ruleFixture(), now.Add(time.Second)), now, at, now).Status != inventory.Timeout {
		t.Fatal("late rules accepted")
	}
	oversized := ruleFixture()
	oversized.Counters = make([]openbsd.PFRuleCounter, 513)
	s.PFRules = success(oversized, now)
	other.publish(s, now, now)
	if read(t, other, ID{}).PFRules.LatestStatus != inventory.LimitExceeded {
		t.Fatal("unbounded rows")
	}
}
func TestRuleCollectorSharesSchedulerAndShutdown(t *testing.T) {
	entered := make(chan struct{}, 1)
	c := cacheFor(t, func(context.Context) inventory.Snapshot { return fixture(time.Now()) })
	c.rules = func(ctx context.Context) inventory.Section[openbsd.PFRules] {
		entered <- struct{}{}
		started := time.Now()
		<-ctx.Done()
		return failedSection[openbsd.PFRules](inventory.Canceled, started, time.Now())
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- c.runLoop(ctx, make(chan time.Time)) }()
	<-entered
	for i := 0; i < 20; i++ {
		if c.Refresh() != Coalesced {
			t.Fatal("parallel rules scheduled")
		}
	}
	if _, err := c.Read(ID{}); !errors.Is(err, ErrPending) {
		t.Fatal("partial generation leaked")
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	v := read(t, c, ID{})
	if !v.Stopped || v.PFRules.Facts != nil || v.PFRules.LatestStatus != inventory.Canceled || v.OS.Facts != nil {
		t.Fatal("shutdown retained canceled candidate")
	}
}
