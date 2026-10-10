// SPDX-License-Identifier: BSD-3-Clause
package observation

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/gonz0w/arxwall-core/internal/inventory"
)

func serviceFixture(at time.Time) inventory.Section[[]inventory.Service] {
	rows := []inventory.Service{}
	for _, name := range []string{"dhcpd", "dhcpleased", "iked", "nsd", "ntpd", "rad", "relayd", "slaacd", "sshd", "syslogd", "unbound", "unwind"} {
		rows = append(rows, inventory.Service{Name: name})
	}
	rows[8].ObservedProcesses = 3
	return success(rows, at)
}

func TestServicesOwnershipFreshnessFailureAndPinning(t *testing.T) {
	c := cacheFor(t, nil)
	at := time.Now()
	now := at
	c.now = func() time.Time { return now }
	s := fixture(at)
	s.Services = serviceFixture(at)
	c.publish(s, at, at)
	first := read(t, c, ID{})
	(*s.Services.Facts)[8].ObservedProcesses = 99
	(*first.Services.Facts)[8].Name = "reader changed"
	if v := read(t, c, first.ID); v.Services.State != Ready || (*v.Services.Facts)[8].Name != "sshd" || (*v.Services.Facts)[8].ObservedProcesses != 3 {
		t.Fatal("service cache ownership failed")
	}
	now = at.Add(freshFor)
	if read(t, c, first.ID).Services.State != Ready {
		t.Fatal("freshness boundary")
	}
	now = now.Add(time.Nanosecond)
	if read(t, c, first.ID).Services.State != Stale {
		t.Fatal("aged service facts")
	}
	s = fixture(now)
	s.Services = failedSection[[]inventory.Service](inventory.Timeout, now, now)
	c.publish(s, now, now)
	v := read(t, c, ID{})
	if v.Services.State != Stale || v.Services.LatestStatus != inventory.Timeout || v.Services.FactsCompleted != at || (*v.Services.Facts)[8].ObservedProcesses != 3 || v.OS.State != Ready || read(t, c, first.ID).Services.LatestStatus != inventory.Ready {
		t.Fatal("service failure changed independent or pinned facts")
	}
	for n := 0; n < retained-1; n++ {
		c.publish(s, now, now)
	}
	if _, err := c.Read(first.ID); !errors.Is(err, ErrExpired) {
		t.Fatal("service generation not evicted")
	}
}

func TestServicesMissingAndInvalidCacheInput(t *testing.T) {
	at := time.Now()
	for _, mutate := range []func(*inventory.Section[[]inventory.Service]){
		func(s *inventory.Section[[]inventory.Service]) { s.Status = inventory.PermissionDenied },
		func(s *inventory.Section[[]inventory.Service]) { s.Facts = nil },
		func(s *inventory.Section[[]inventory.Service]) { (*s.Facts)[0].Name = "arbitrary" },
		func(s *inventory.Section[[]inventory.Service]) { *s.Facts = (*s.Facts)[:11] },
		func(s *inventory.Section[[]inventory.Service]) {
			(*s.Facts)[0], (*s.Facts)[1] = (*s.Facts)[1], (*s.Facts)[0]
		},
		func(s *inventory.Section[[]inventory.Service]) { (*s.Facts)[8].StoppedProcesses = 4 },
		func(s *inventory.Section[[]inventory.Service]) {
			(*s.Facts)[8].StoppedProcesses, (*s.Facts)[8].ZombieProcesses = ^uint32(0), 1
		},
		func(s *inventory.Section[[]inventory.Service]) {
			(*s.Facts)[0].ObservedProcesses, (*s.Facts)[1].ObservedProcesses = 16384, 1
		},
		func(s *inventory.Section[[]inventory.Service]) { (*s.Facts)[0].ObservedProcesses = 16385 },
	} {
		c := cacheFor(t, nil)
		s := fixture(at)
		s.Services = serviceFixture(at)
		mutate(&s.Services)
		c.publish(s, at, at)
		v := read(t, c, ID{})
		if v.Services.State != Missing || v.Services.Facts != nil || v.Services.LatestStatus == inventory.Ready || v.OS.State != Ready {
			t.Fatal("invalid/missing service result fabricated facts")
		}
	}
}

func TestServicesConcurrentCopies(t *testing.T) {
	c := cacheFor(t, nil)
	at := time.Now()
	s := fixture(at)
	s.Services = serviceFixture(at)
	c.publish(s, at, at)
	var wg sync.WaitGroup
	for n := 0; n < 16; n++ {
		wg.Go(func() {
			for k := 0; k < 20; k++ {
				v := read(t, c, ID{})
				(*v.Services.Facts)[8].Name = "changed"
			}
		})
	}
	for n := 0; n < 20; n++ {
		c.publish(s, at, at)
	}
	wg.Wait()
	if (*read(t, c, ID{}).Services.Facts)[8].Name != "sshd" {
		t.Fatal("concurrent ownership")
	}
}

func TestServicesCancellationAndLateDeadline(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		c := cacheFor(t, func(ctx context.Context) inventory.Snapshot {
			s := fixture(time.Now())
			s.Services = serviceFixture(time.Now())
			if canceled {
				cancel()
			}
			<-ctx.Done()
			if !canceled {
				s.Services = serviceFixture(time.Now())
			}
			return s
		})
		_ = c.runLoop(ctx, nil)
		cancel()
		v := read(t, c, ID{})
		want := inventory.Timeout
		if canceled {
			want = inventory.Canceled
		}
		if v.Services.Facts != nil || v.Services.State != Missing || v.Services.LatestStatus != want {
			t.Fatal("late/canceled service candidate published facts")
		}
	}
}
