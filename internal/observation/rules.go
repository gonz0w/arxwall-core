// SPDX-License-Identifier: BSD-3-Clause
package observation

import (
	"context"
	"errors"
	"time"

	"github.com/gonz0w/arxwall-core/internal/inventory"
	"github.com/gonz0w/arxwall-core/internal/pfhelper"
	"github.com/gonz0w/arxwall-core/internal/pfruleworker"
	"github.com/gonz0w/arxwall-core/internal/platform/openbsd"
)

// NewWithPFRules configures fixed readers before the single scheduler starts.
// Aggregate PF is independently optional; rule failure never triggers recovery.
func NewWithPFRules(pf *pfhelper.Client, rules *pfruleworker.ListenerClient) (*Cache, error) {
	if rules == nil {
		return nil, pfruleworker.ErrClient
	}
	var c *Cache
	var err error
	if pf != nil {
		c, err = NewWithPF(pf)
	} else {
		c, err = New()
	}
	if err != nil {
		return nil, err
	}
	c.rules = func(ctx context.Context) inventory.Section[openbsd.PFRules] { return readRules(ctx, rules.Read) }
	return c, nil
}
func (c *Cache) PFRulesConfigured() bool { return c.rules != nil }

func readRules(ctx context.Context, read func(context.Context) (openbsd.PFRules, error)) inventory.Section[openbsd.PFRules] {
	s := inventory.Section[openbsd.PFRules]{Started: time.Now().UTC()}
	r, err := read(ctx)
	s.Completed = time.Now().UTC()
	s.Status = inventory.NativeError
	if err != nil {
		switch {
		case errors.Is(err, context.Canceled):
			s.Status = inventory.Canceled
		case errors.Is(err, context.DeadlineExceeded):
			s.Status = inventory.Timeout
		case errors.Is(err, pfruleworker.ErrFrame):
			s.Status = inventory.Malformed
		case errors.Is(err, pfruleworker.ErrWorkerLimit):
			s.Status = inventory.LimitExceeded
		case errors.Is(err, pfruleworker.ErrPeer), errors.Is(err, pfruleworker.ErrClient):
			s.Status = inventory.PermissionDenied
		case errors.Is(err, openbsd.ErrUnavailable):
			s.Status = inventory.Unsupported
		}
		return s
	}
	if _, err = pfruleworker.Encode(r); err != nil {
		s.Status = inventory.Malformed
		return s
	}
	s.Status, s.Facts = inventory.Ready, &r
	return s
}
func cloneRules(p *openbsd.PFRules) *openbsd.PFRules {
	if p == nil {
		return nil
	}
	v := *p
	v.Counters = append([]openbsd.PFRuleCounter{}, p.Counters...)
	return &v
}
func validRules(v openbsd.PFRules) bool { _, err := pfruleworker.Encode(v); return err == nil }
