// SPDX-License-Identifier: BSD-3-Clause
package observation

import (
	"context"
	"testing"
	"time"

	"github.com/gonz0w/arxwall-core/internal/inventory"
	"github.com/gonz0w/arxwall-core/internal/pfhelper"
	"github.com/gonz0w/arxwall-core/internal/platform/openbsd"
)

func TestPFFailureMappingDoesNotFabricateFacts(t *testing.T) {
	for _, test := range []struct {
		response string
		err      error
		want     inventory.Status
	}{
		{"unauthorized", nil, inventory.PermissionDenied}, {"permission-denied", nil, inventory.PermissionDenied},
		{"timeout", nil, inventory.Timeout}, {"unsupported", nil, inventory.Unsupported}, {"invalid-request", nil, inventory.Malformed}, {"native-error", nil, inventory.NativeError},
		{"", pfhelper.ErrTransport, inventory.NativeError}, {"", pfhelper.ErrResponse, inventory.Malformed}, {"", pfhelper.ErrPeer, inventory.PermissionDenied},
		{"", context.Canceled, inventory.Canceled}, {"", context.DeadlineExceeded, inventory.Timeout}, {"", openbsd.ErrUnavailable, inventory.Unsupported}, {"future", nil, inventory.Malformed},
	} {
		s := readPF(context.Background(), func(context.Context) (pfhelper.Response, error) {
			return pfhelper.Response{Status: test.response}, test.err
		})
		if s.Status != test.want || s.Facts != nil || s.Completed.Before(s.Started) {
			t.Fatal("PF failure hidden or fabricated")
		}
	}
}

func TestPFRetentionIsolationAndDeadline(t *testing.T) {
	c := cacheFor(t, nil)
	at := time.Now()
	now := at
	c.now = func() time.Time { return now }
	s := fixture(at)
	s.PF = success(inventory.PFStatus{Enabled: true, StateCount: ^uint64(0)}, at)
	c.publish(s, at, at)
	first := read(t, c, ID{})
	if first.PF.State != Ready || first.PF.Facts.StateCount != ^uint64(0) {
		t.Fatal("PF success")
	}
	s.PF.Facts.StateCount = 0
	first.PF.Facts.Enabled = false
	if v := read(t, c, first.ID); !v.PF.Facts.Enabled || v.PF.Facts.StateCount != ^uint64(0) {
		t.Fatal("PF aliasing")
	}
	now = at.Add(time.Second)
	s = fixture(now)
	s.PF = failedSection[inventory.PFStatus](inventory.NativeError, now, now)
	c.publish(s, now, now)
	v := read(t, c, ID{})
	if v.PF.State != Stale || v.PF.LatestStatus != inventory.NativeError || v.PF.FactsCompleted != at || v.PF.AttemptCompleted != now || v.PF.Facts.StateCount != ^uint64(0) {
		t.Fatal("PF outage became disabled/zero/fresh")
	}
	if read(t, c, first.ID).PF.LatestStatus != inventory.Ready {
		t.Fatal("old PF generation mutated")
	}
	other := cacheFor(t, nil)
	other.publish(s, now, now)
	if v := read(t, other, ID{}); v.PF.State != Missing || v.PF.Facts != nil {
		t.Fatal("first failure became zero")
	}
	late := success(inventory.PFStatus{}, now.Add(time.Second))
	if timedOut(late, now, at, now).Status != inventory.Timeout {
		t.Fatal("late PF sample accepted")
	}
}
