// SPDX-License-Identifier: BSD-3-Clause
package gatewaytxn

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/gonz0w/arxwall-core/internal/gateway"
)

type memoryRuntime struct {
	facts   Observations
	active  string
	changes int
	fail    int
}

func (m *memoryRuntime) Preflight(context.Context, gateway.Bundle) (Observations, error) {
	return m.facts, nil
}
func (m *memoryRuntime) Replace(_ context.Context, b gateway.Bundle) error {
	m.changes++
	m.active = b.ID
	if m.fail > 0 {
		m.fail--
		return errors.New("partial service startup")
	}
	return nil
}
func (m *memoryRuntime) Verify(_ context.Context, b gateway.Bundle) error {
	if b.ID != m.active {
		return ErrDrift
	}
	return nil
}

func setup(t *testing.T) (*Owner, *memoryRuntime, []byte, Plan) {
	t.Helper()
	root, e := os.OpenRoot(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { root.Close() })
	d := gateway.Defaults()
	old, _ := json.Marshal(d)
	if e = Initialize(root, old); e != nil {
		t.Fatal(e)
	}
	if Initialize(root, old) == nil {
		t.Fatal("adopted existing state")
	}
	rt := &memoryRuntime{facts: Observations{Topology: "boot/1", Policy: "pf/1", Ports: []string{"em0", "em1", "em2"}, Lease: "10.0.0.5/24", Routes: []string{}, VPN: []string{}, Delegation: "2001:db8:42::/60"}}
	owner := New(root, rt)
	if e = owner.Recover(); e != nil {
		t.Fatal(e)
	}
	d["delegation"] = rt.facts.Delegation
	d["lan_addr"] = "192.168.52.1/24"
	raw, _ := json.Marshal(d)
	p, e := owner.Review(t.Context(), raw)
	if e != nil {
		t.Fatal(e)
	}
	return owner, rt, raw, p
}

func TestRecoveryAndConfirmation(t *testing.T) {
	o, rt, raw, p := setup(t)
	ready, reply := make(chan Challenge, 1), make(chan Challenge, 1)
	done := make(chan error, 1)
	go func() { done <- o.Apply(t.Context(), raw, p, Exchange{ready, reply}) }()
	var challenge Challenge
	select {
	case challenge = <-ready:
	case e := <-done:
		t.Fatal(e)
	case <-time.After(time.Second * 5):
		t.Fatal("no challenge")
	}
	pending, e := load(o.root)
	if e != nil || pending.Pending == nil || pending.Confirmed.ID != p.Previous || pending.Pending.ID != p.Candidate || rt.active != p.Candidate {
		t.Fatal("missing recovery intent", e)
	}
	if _, e = o.Review(t.Context(), raw); !errors.Is(e, ErrBusy) {
		t.Fatal("concurrent review", e)
	}
	if e := New(o.root, rt).Recover(); !errors.Is(e, ErrBusy) {
		t.Fatal("second owner admitted", e)
	}
	reply <- challenge
	if e = <-done; e != nil {
		t.Fatal(e)
	}
	rt.active = ""
	if e = New(o.root, rt).Recover(); e != nil || rt.active != p.Candidate {
		t.Fatal(e)
	}
	j, e := load(o.root)
	if e != nil || j.Confirmed.Sequence != 2 || j.Pending != nil {
		t.Fatal(e)
	}
	if e = o.Apply(t.Context(), raw, p, Exchange{}); !errors.Is(e, ErrDrift) {
		t.Fatal(e)
	}
}

func TestRejectBeforeMutation(t *testing.T) {
	for _, alter := range []func(*Observations){
		func(f *Observations) { f.Topology = "other" },
		func(f *Observations) { f.Policy = "other" },
		func(f *Observations) { f.Ports = f.Ports[:2] },
		func(f *Observations) { f.Lease = "192.168.52.12/24" },
		func(f *Observations) { f.Lease = "10.0.0.6/24" },
		func(f *Observations) { f.Routes = []string{"192.168.60.0/23"} },
		func(f *Observations) { f.VPN = []string{"2001:db8:42:1::/64"} },
		func(f *Observations) { f.Routes = nil },
		func(f *Observations) { f.Delegation = "" },
	} {
		o, rt, raw, p := setup(t)
		alter(&rt.facts)
		if e := o.Apply(t.Context(), raw, p, Exchange{}); !errors.Is(e, ErrDrift) || rt.changes != 1 {
			t.Fatal(e)
		}
	}
	o, rt, _, _ := setup(t)
	d := gateway.Defaults()
	d["dmz_mode"], d["tag"] = "tagged", "9"
	raw, _ := json.Marshal(d)
	if _, e := o.Review(t.Context(), raw); !errors.Is(e, ErrDrift) {
		t.Fatal(e)
	}
	rt.facts.Tagged = &gateway.Link{Name: "vlan9", Parent: "em1", Tag: 9}
	if _, e := o.Review(t.Context(), raw); e != nil {
		t.Fatal(e)
	}
}

func TestRollbackAndInterlock(t *testing.T) {
	for _, scenario := range []string{"timeout", "cancel", "partial", "wrong-attempt", "rollback-failed", "crash", "malformed", "staging-blocked"} {
		t.Run(scenario, func(t *testing.T) {
			o, rt, raw, p := setup(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			ready, reply := make(chan Challenge, 1), make(chan Challenge, 1)
			switch scenario {
			case "timeout":
				o.window = 25 * time.Millisecond
			case "cancel":
				go func() { <-ready; cancel() }()
			case "partial":
				rt.fail = 1
			case "wrong-attempt":
				reply <- Challenge{Plan: p}
			case "rollback-failed":
				rt.fail = 2
			case "crash":
				j, _ := load(o.root)
				j.Pending = &record{2, p.Candidate, raw}
				if e := save(o.root, j); e != nil {
					t.Fatal(e)
				}
				rt.active = p.Candidate
				if e := New(o.root, rt).Recover(); e != nil || rt.active != p.Previous {
					t.Fatal(e)
				}
				return
			case "malformed":
				if e := o.root.WriteFile(selector, []byte("{}"), 0600); e != nil {
					t.Fatal(e)
				}
				if e := o.Recover(); !errors.Is(e, ErrRecovery) || rt.changes != 1 {
					t.Fatal(e)
				}
				return
			case "staging-blocked":
				if e := o.root.Mkdir("gateway.next", 0700); e != nil {
					t.Fatal(e)
				}
				if e := o.root.WriteFile("gateway.next/block", nil, 0600); e != nil {
					t.Fatal(e)
				}
				if e := o.Apply(ctx, raw, p, Exchange{}); !errors.Is(e, ErrRecovery) || rt.changes != 1 {
					t.Fatal(e)
				}
				return
			}
			err := o.Apply(ctx, raw, p, Exchange{ready, reply})
			if scenario == "rollback-failed" {
				if !errors.Is(err, ErrRecovery) {
					t.Fatal(err)
				}
				if _, e := o.Review(ctx, raw); !errors.Is(e, ErrRecovery) {
					t.Fatal(e)
				}
				if e := o.Recover(); e != nil {
					t.Fatal(e)
				}
			} else if !errors.Is(err, ErrRestored) {
				t.Fatal(err)
			}
			j, e := load(o.root)
			if e != nil || j.Pending != nil || rt.active != p.Previous || j.Confirmed.ID != p.Previous {
				t.Fatal("incomplete rollback", e)
			}
		})
	}
}

func TestDriftAtConfirmation(t *testing.T) {
	o, rt, raw, p := setup(t)
	ready, reply := make(chan Challenge), make(chan Challenge)
	go func() {
		c := <-ready
		rt.facts.Lease = "10.0.0.8/24"
		reply <- c
	}()
	e := o.Apply(t.Context(), raw, p, Exchange{ready, reply})
	if !errors.Is(e, ErrDrift) || !errors.Is(e, ErrRestored) || rt.active != p.Previous {
		t.Fatal(e)
	}
}

func TestReviewConsumedAndExpires(t *testing.T) {
	o, rt, raw, first := setup(t)
	p, e := o.Review(t.Context(), raw)
	if e != nil || p == first {
		t.Fatal(e)
	}
	if e = o.Apply(t.Context(), raw, first, Exchange{}); !errors.Is(e, ErrDrift) {
		t.Fatal(e)
	}
	o.expires = time.Now()
	if e = o.Apply(t.Context(), raw, p, Exchange{}); !errors.Is(e, ErrDrift) {
		t.Fatal(e)
	}
	if rt.changes != 1 || o.reviewed != (Plan{}) {
		t.Fatal("expired plan accepted or retained")
	}
}

func TestCommitStorageFailureRestoresLiveGeneration(t *testing.T) {
	o, rt, raw, p := setup(t)
	ready, reply := make(chan Challenge), make(chan Challenge)
	done := make(chan error, 1)
	go func() { done <- o.Apply(t.Context(), raw, p, Exchange{ready, reply}) }()
	select {
	case c := <-ready:
		if e := o.root.Mkdir("gateway.next", 0700); e != nil {
			t.Fatal(e)
		}
		reply <- c
	case e := <-done:
		t.Fatal(e)
	case <-time.After(5 * time.Second):
		t.Fatal("missing confirmation challenge")
	}
	if e := <-done; !errors.Is(e, ErrRecovery) || rt.active != p.Previous {
		t.Fatal("failed commit left candidate active", e)
	}
	if _, e := o.Review(t.Context(), raw); !errors.Is(e, ErrRecovery) {
		t.Fatal("storage interlock cleared", e)
	}
	j, e := load(o.root)
	if e != nil || j.Pending == nil || j.Confirmed.ID != p.Previous {
		t.Fatal("lost rollback record", e)
	}
}
