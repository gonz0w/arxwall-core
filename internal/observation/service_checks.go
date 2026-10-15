// SPDX-License-Identifier: BSD-3-Clause
package observation

import (
	"context"
	"errors"
	"time"

	"github.com/gonz0w/arxwall-core/internal/inventory"
	"github.com/gonz0w/arxwall-core/internal/ntpdstatus"
	"github.com/gonz0w/arxwall-core/internal/pfhelper"
	"github.com/gonz0w/arxwall-core/internal/pfruleworker"
	"github.com/gonz0w/arxwall-core/internal/platform/openbsd"
)

// NewWithNTPD composes the fixed reader before the one scheduler starts. It
// acquires no native privilege and never launches or recovers a helper.
func NewWithNTPD(pf *pfhelper.Client, rules *pfruleworker.ListenerClient, ntpd *ntpdstatus.Client) (*Cache, error) {
	if ntpd == nil {
		return nil, ntpdstatus.ErrClient
	}
	var c *Cache
	var err error
	if rules != nil {
		c, err = NewWithPFRules(pf, rules)
	} else if pf != nil {
		c, err = NewWithPF(pf)
	} else {
		c, err = New()
	}
	if err != nil {
		return nil, err
	}
	c.checks = func(ctx context.Context) inventory.Section[inventory.ServiceCheck] {
		return readServiceCheck(ctx, ntpd.Read)
	}
	return c, nil
}
func readServiceCheck(ctx context.Context, read func(context.Context) (bool, error)) inventory.Section[inventory.ServiceCheck] {
	s := inventory.Section[inventory.ServiceCheck]{Started: time.Now().UTC(), Status: inventory.NativeError}
	synced, err := read(ctx)
	s.Completed = time.Now().UTC()
	if err == nil {
		s.Status = inventory.Ready
		s.Facts = &inventory.ServiceCheck{Synchronized: synced}
		return s
	}
	switch {
	case errors.Is(err, context.Canceled):
		s.Status = inventory.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		s.Status = inventory.Timeout
	case errors.Is(err, ntpdstatus.ErrPeer), errors.Is(err, ntpdstatus.ErrClient):
		s.Status = inventory.PermissionDenied
	case errors.Is(err, openbsd.ErrUnavailable):
		s.Status = inventory.Unsupported
	case errors.Is(err, ntpdstatus.ErrFrame):
		s.Status = inventory.Malformed
	case errors.Is(err, ntpdstatus.ErrLimit):
		s.Status = inventory.LimitExceeded
	}
	return s
}
