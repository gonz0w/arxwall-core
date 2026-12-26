// SPDX-License-Identifier: BSD-3-Clause
package inventory

import (
	"context"
	"testing"
	"time"
)

func TestEndpointFrame(t *testing.T) {
	const good = "AXR1???????11??\n"
	f, err := parseEndpoints([]byte(good))
	if err != nil || string(f[:]) != "???????11??" {
		t.Fatal("frame order")
	}
	for _, v := range []string{"", good[1:], good + good, good + "x", good[:15], "AXR2???????11??\n", "AXR1???????1x??\n"} {
		if _, err := parseEndpoints([]byte(v)); err == nil {
			t.Fatalf("accepted %q", v)
		}
	}
}

// Model a deadline that has elapsed before the timer delivers cancellation.
type elapsedEndpointDeadline struct{ context.Context }

func (elapsedEndpointDeadline) Deadline() (time.Time, bool) { return time.Unix(1, 0), true }

func TestEndpointBudgetBeforeProfile(t *testing.T) {
	canceled, stop := context.WithCancel(context.Background())
	stop()
	expired, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	for _, tc := range []struct {
		name string
		ctx  context.Context
		want Status
	}{
		{"canceled", canceled, Canceled},
		{"expired", expired, Timeout},
		{"timer pending", elapsedEndpointDeadline{context.Background()}, Timeout},
	} {
		if !installedObserver {
			tc.want = NotCollected
		}
		got := ReadEndpoints(tc.ctx)
		if got.Status != tc.want || got.Facts != nil || got.Started.IsZero() || got.Completed.Before(got.Started) {
			t.Errorf("%s: got %+v, want %s without facts", tc.name, got, tc.want)
		}
	}
}
