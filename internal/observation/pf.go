// SPDX-License-Identifier: BSD-3-Clause
package observation

import (
	"context"
	"errors"
	"time"

	"github.com/gonz0w/arxwall-core/internal/inventory"
	"github.com/gonz0w/arxwall-core/internal/pfhelper"
	"github.com/gonz0w/arxwall-core/internal/platform/openbsd"
)

// NewWithPF attaches an explicit client to the same single collector owner.
// Missing/offline helpers are observation failures; they never trigger startup,
// privilege acquisition, retries or a native configuration change.
func NewWithPF(client *pfhelper.Client) (*Cache, error) {
	if client == nil {
		return nil, pfhelper.ErrClient
	}
	c, err := New()
	if err != nil {
		return nil, err
	}
	c.pf = func(ctx context.Context) inventory.Section[inventory.PFStatus] { return readPF(ctx, client.Read) }
	return c, nil
}

func (c *Cache) PFConfigured() bool { return c.pf != nil }

func readPF(ctx context.Context, read func(context.Context) (pfhelper.Response, error)) inventory.Section[inventory.PFStatus] {
	s := inventory.Section[inventory.PFStatus]{Started: time.Now().UTC()}
	r, err := read(ctx)
	s.Completed = time.Now().UTC()
	s.Status = inventory.NativeError
	if err != nil {
		switch {
		case errors.Is(err, context.Canceled):
			s.Status = inventory.Canceled
		case errors.Is(err, context.DeadlineExceeded):
			s.Status = inventory.Timeout
		case errors.Is(err, pfhelper.ErrResponse):
			s.Status = inventory.Malformed
		case errors.Is(err, pfhelper.ErrPeer):
			s.Status = inventory.PermissionDenied
		case errors.Is(err, openbsd.ErrUnavailable):
			s.Status = inventory.Unsupported
		}
		return s
	}
	switch r.Status {
	case "ready":
		if r.PF == nil {
			s.Status = inventory.Malformed
			break
		}
		s.Status = inventory.Ready
		s.Facts = &inventory.PFStatus{Enabled: r.PF.Enabled, StateCount: r.PF.StateCount}
	case "unauthorized", "permission-denied":
		s.Status = inventory.PermissionDenied
	case "timeout":
		s.Status = inventory.Timeout
	case "unsupported":
		s.Status = inventory.Unsupported
	case "invalid-request":
		s.Status = inventory.Malformed
	case "native-error":
		s.Status = inventory.NativeError
	default:
		s.Status = inventory.Malformed
	}
	return s
}
