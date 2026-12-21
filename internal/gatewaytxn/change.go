// SPDX-License-Identifier: BSD-3-Clause
package gatewaytxn

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"os"
	"sync"
	"time"

	"github.com/gonz0w/arxwall-core/internal/gateway"
)

var (
	ErrRecovery = errors.New("gateway: reconciliation required")
	ErrRestored = errors.New("gateway: restored previous generation")
	ErrBusy     = errors.New("gateway: change already in progress")
)

// Runtime is supplied only by the exclusive recovery owner. Preflight may
// stage private inputs and must verify syntax without changing live state. Replace must reconcile even a
// partially applied generation, verify readback and honor cancellation.
type Runtime interface {
	Preflight(context.Context, gateway.Bundle) (Observations, error)
	Replace(context.Context, gateway.Bundle) error
	Verify(context.Context, gateway.Bundle) error
}

// Owner serializes the recovery worker. Keep the directory exclusively held
// for its entire lifetime. It must not be shared with a web or CLI process.
type Owner struct {
	mu       sync.Mutex
	root     *os.Root
	rt       Runtime
	ready    bool
	window   time.Duration
	reviewed Plan
	expires  time.Time
}

func New(root *os.Root, rt Runtime) *Owner {
	return &Owner{root: root, rt: rt, window: 120 * time.Second}
}

// Recover always reasserts the last durable selection, including on cold boot.
// A pending record never resumes its deadline after a restart.
func (o *Owner) Recover() error {
	if !o.mu.TryLock() {
		return ErrBusy
	}
	defer o.mu.Unlock()
	guard, err := lock(o.root)
	if err != nil {
		return err
	}
	defer guard.Close()
	o.ready = false
	o.reviewed = Plan{}
	j, e := load(o.root)
	if e != nil {
		return errors.Join(ErrRecovery, e)
	}
	return o.restore(j)
}

func (o *Owner) restore(j journal) error {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	b, e := j.Confirmed.compile()
	if e == nil {
		e = o.rt.Replace(ctx, b)
	}
	if e == nil {
		e = o.rt.Verify(ctx, b)
	}
	if e == nil && j.Pending != nil {
		e = save(o.root, journal{Confirmed: j.Confirmed})
	}
	if e != nil {
		return errors.Join(ErrRecovery, e)
	}
	o.ready = true
	return nil
}

func (o *Owner) check(ctx context.Context, raw []byte) (journal, Plan, error) {
	if !o.ready {
		return journal{}, Plan{}, ErrRecovery
	}
	j, e := load(o.root)
	if e != nil || j.Pending != nil || j.Confirmed.Sequence == ^uint64(0) {
		o.ready = false
		return journal{}, Plan{}, ErrRecovery
	}
	b, e := gateway.Compile(raw)
	if e != nil {
		return journal{}, Plan{}, e
	}
	current, _ := j.Confirmed.compile()
	if e = o.rt.Verify(ctx, current); e != nil {
		return journal{}, Plan{}, errors.Join(ErrDrift, e)
	}
	facts, e := o.rt.Preflight(ctx, b)
	if e != nil {
		return journal{}, Plan{}, e
	}
	p, e := plan(j.Confirmed, raw, facts)
	return j, p, e
}

func (o *Owner) Review(ctx context.Context, raw []byte) (Plan, error) {
	if !o.mu.TryLock() {
		return Plan{}, ErrBusy
	}
	defer o.mu.Unlock()
	guard, err := lock(o.root)
	if err != nil {
		return Plan{}, err
	}
	defer guard.Close()
	o.reviewed = Plan{}
	_, p, e := o.check(ctx, raw)
	if e != nil {
		return Plan{}, e
	}
	rand.Read(p.Attempt[:])
	o.reviewed = p
	o.expires = time.Now().Add(5 * time.Minute)
	return p, nil
}

// Challenge is sent to the admitted verifier only after native readback.
// The nonce distinguishes identical proposals across retries and restarts.
// Matching a challenge is correlation, never a substitute for authentication.
type Challenge struct {
	Plan  Plan
	Nonce [32]byte
}
type Exchange struct {
	Ready     chan<- Challenge
	Confirmed <-chan Challenge
}

// Apply runs in the recovery owner after separate apply admission. Only the
// trusted fresh-path verifier may deliver confirmation for this attempt. A
// caller disappearing, closing the channel or withholding approval rolls back.
func (o *Owner) Apply(ctx context.Context, raw []byte, expected Plan, exchange Exchange) error {
	if !o.mu.TryLock() {
		return ErrBusy
	}
	defer o.mu.Unlock()
	guard, err := lock(o.root)
	if err != nil {
		return err
	}
	defer guard.Close()
	if expected != o.reviewed || expected == (Plan{}) {
		return ErrDrift
	}
	o.reviewed = Plan{}
	if len(raw) > gateway.Limit {
		return gateway.ErrDraft
	}
	raw = bytes.Clone(raw)
	j, p, e := o.check(ctx, raw)
	if e != nil {
		return e
	}
	p.Attempt = expected.Attempt
	if expected != p || ctx.Err() != nil || !time.Now().Before(o.expires) {
		return ErrDrift
	}
	next := record{p.Sequence + 1, p.Candidate, raw}
	j.Pending = &next
	o.ready = false
	timer, stop := context.WithTimeout(ctx, o.window)
	defer stop()
	if e = save(o.root, j); e != nil {
		return errors.Join(ErrRecovery, e)
	}
	candidate, _ := next.compile()
	e = timer.Err()
	if e == nil {
		e = o.rt.Replace(timer, candidate)
	}
	if e == nil {
		e = o.rt.Verify(timer, candidate)
	}
	if e == nil {
		challenge := Challenge{Plan: p}
		rand.Read(challenge.Nonce[:])
		select {
		case exchange.Ready <- challenge:
			select {
			case answer, ok := <-exchange.Confirmed:
				if !ok || answer != challenge {
					e = ErrDrift
				}
			case <-timer.Done():
				e = timer.Err()
			}
		case <-timer.Done():
			e = timer.Err()
		}
	}
	if e == nil {
		e = timer.Err()
	}
	// A timely approval may settle after the admission deadline. Recheck
	// readback under the owner before flipping the durable selector.
	if e == nil {
		settle, done := context.WithTimeout(context.Background(), 15*time.Second)
		e = o.rt.Verify(settle, candidate)
		if e == nil {
			var facts Observations
			facts, e = o.rt.Preflight(settle, candidate)
			if e == nil {
				actual, err := plan(j.Confirmed, raw, facts)
				actual.Attempt = p.Attempt
				if err != nil || actual != p {
					e = ErrDrift
				}
			}
		}
		if e == nil {
			e = settle.Err()
		}
		done()
	}
	if e == nil {
		if e = save(o.root, journal{Confirmed: next}); e != nil {
			// If the old selector is still armed, return to it immediately.
			// A visible new selector after a failed sync is indeterminate.
			actual, readErr := load(o.root)
			if readErr == nil && actual.Pending != nil && actual.Confirmed.ID == p.Previous && actual.Confirmed.Sequence == p.Sequence {
				if restoreErr := o.restore(actual); restoreErr != nil {
					return errors.Join(restoreErr, e)
				}
				return errors.Join(ErrRestored, e)
			}
			return errors.Join(ErrRecovery, e, readErr)
		}
		o.ready = true
		return nil
	}
	if restoreErr := o.restore(j); restoreErr != nil {
		return errors.Join(restoreErr, e)
	}
	return errors.Join(ErrRestored, e)
}
