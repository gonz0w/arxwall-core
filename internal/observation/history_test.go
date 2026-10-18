// SPDX-License-Identifier: BSD-3-Clause
package observation

import (
	"errors"
	"fmt"
	"math"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/gonz0w/arxwall-core/internal/inventory"
)

func trafficRead(t *testing.T, c *Cache, id ID) TrafficHistory {
	t.Helper()
	h, err := c.Traffic(id, "em0")
	if err != nil {
		t.Fatal(err)
	}
	return h
}
func trafficPublish(c *Cache, at time.Time, rx, tx uint64) {
	s := fixture(at)
	(*s.Counters.Facts)[0].ReceivedBytes, (*s.Counters.Facts)[0].SentBytes = rx, tx
	c.publish(s, at, at)
}

func TestTrafficExactDeltaAndZero(t *testing.T) {
	c := cacheFor(t, nil)
	at := time.Now()
	trafficPublish(c, at, 0, math.MaxUint64-1)
	trafficPublish(c, at.Add(10*time.Second+7), math.MaxUint64, math.MaxUint64)
	h := trafficRead(t, c, ID{})
	if len(h.Samples) != 2 || h.Samples[0].Continuity != TrafficBaseline || h.Samples[0].Delta != nil {
		t.Fatal("baseline fabricated a delta")
	}
	p := h.Samples[1]
	if p.Continuity != TrafficContinuous || p.Delta == nil || *p.Delta != (TrafficDelta{math.MaxUint64, 1, uint64(10*time.Second + 7)}) {
		t.Fatal("precision lost", p)
	}
	trafficPublish(c, at.Add(20*time.Second+7), math.MaxUint64, math.MaxUint64)
	p = trafficRead(t, c, ID{}).Samples[2]
	if p.Delta == nil || p.Delta.Received != 0 || p.Delta.Sent != 0 {
		t.Fatal("genuine zero lost")
	}
}

func TestTrafficFailuresNeverRepeatRetainedCounters(t *testing.T) {
	for _, status := range []inventory.Status{inventory.Timeout, inventory.PermissionDenied, inventory.NativeError, inventory.Canceled, inventory.NotCollected, inventory.Unsupported, inventory.Malformed, inventory.LimitExceeded} {
		t.Run(string(status), func(t *testing.T) {
			c := cacheFor(t, nil)
			at := time.Now()
			trafficPublish(c, at, 50, 70)
			s := fixture(at.Add(10 * time.Second))
			s.Counters.Status = status // Even an attached fact is not usable.
			c.publish(s, s.Counters.Started, s.Counters.Completed)
			h := trafficRead(t, c, ID{})
			if h.Observation.Counters.Facts == nil || h.Samples[1].Totals != nil || h.Samples[1].Delta != nil || h.Samples[1].Continuity != TrafficCounterUnavailable || h.Samples[1].CounterStatus != status {
				t.Fatal("stale counters became a sample")
			}
			trafficPublish(c, at.Add(20*time.Second), 100, 140)
			p := trafficRead(t, c, ID{}).Samples[2]
			if p.Totals == nil || p.Delta != nil || p.Continuity != TrafficBaseline {
				t.Fatal("bridged failure")
			}
			trafficPublish(c, at.Add(30*time.Second), 101, 141)
			if trafficRead(t, c, ID{}).Samples[3].Delta == nil {
				t.Fatal("never recovered")
			}
		})
	}
}

func TestTrafficCounterReset(t *testing.T) {
	for _, totals := range [][2]uint64{{9, 20}, {10, 19}, {0, 0}} {
		c := cacheFor(t, nil)
		at := time.Now()
		trafficPublish(c, at, 10, 20)
		trafficPublish(c, at.Add(time.Second), totals[0], totals[1])
		p := trafficRead(t, c, ID{}).Samples[1]
		if p.Continuity != TrafficCounterReset || p.Delta != nil || p.Totals == nil {
			t.Fatal("reset fabricated rate")
		}
		trafficPublish(c, at.Add(2*time.Second), totals[0]+1, totals[1]+1)
		if trafficRead(t, c, ID{}).Samples[2].Delta == nil {
			t.Fatal("reset did not recover")
		}
	}
}

func TestTrafficObservedIdentityChanges(t *testing.T) {
	for name, mutate := range map[string]func(*inventory.Snapshot){
		"index":  func(s *inventory.Snapshot) { (*s.Interfaces.Facts)[0].Index++ },
		"domain": func(s *inventory.Snapshot) { (*s.Interfaces.Facts)[0].RoutingDomain++ },
		"flags":  func(s *inventory.Snapshot) { (*s.Interfaces.Facts)[0].Flags++ },
		"mtu":    func(s *inventory.Snapshot) { *(*s.Interfaces.Facts)[0].MTU = 9000; (*s.Counters.Facts)[0].MTU = 9000 },
	} {
		t.Run(name, func(t *testing.T) {
			c := cacheFor(t, nil)
			at := time.Now()
			trafficPublish(c, at, 1, 1)
			s := fixture(at.Add(time.Second))
			mutate(&s)
			c.publish(s, s.Counters.Started, s.Counters.Completed)
			p := trafficRead(t, c, ID{}).Samples[1]
			if p.Delta != nil || p.Continuity != TrafficIdentityChanged {
				t.Fatal("identity change bridged")
			}
		})
	}
}

func TestTrafficUncertainIdentity(t *testing.T) {
	for name, mutate := range map[string]func(*inventory.Snapshot){
		"failed":       func(s *inventory.Snapshot) { s.Interfaces.Status = inventory.Timeout },
		"nil-mtu":      func(s *inventory.Snapshot) { (*s.Interfaces.Facts)[0].MTU = nil },
		"zero-mtu":     func(s *inventory.Snapshot) { *(*s.Interfaces.Facts)[0].MTU = 0 },
		"zero-index":   func(s *inventory.Snapshot) { (*s.Interfaces.Facts)[0].Index = 0 },
		"mtu-mismatch": func(s *inventory.Snapshot) { (*s.Counters.Facts)[0].MTU++ },
		"missing":      func(s *inventory.Snapshot) { *s.Interfaces.Facts = nil },
	} {
		t.Run(name, func(t *testing.T) {
			c := cacheFor(t, nil)
			at := time.Now()
			trafficPublish(c, at, 1, 1)
			s := fixture(at.Add(time.Second))
			mutate(&s)
			c.publish(s, s.Counters.Started, s.Counters.Completed)
			p := trafficRead(t, c, ID{}).Samples[1]
			if p.Totals == nil || p.Identity != nil || p.Delta != nil || p.Continuity != TrafficIdentityUnavailable {
				t.Fatal("uncertain identity accepted")
			}
			trafficPublish(c, at.Add(2*time.Second), 3, 3)
			if trafficRead(t, c, ID{}).Samples[2].Delta != nil {
				t.Fatal("bridged identity outage")
			}
		})
	}
}

func TestTrafficDisappearanceAndReappearance(t *testing.T) {
	c := cacheFor(t, nil)
	at := time.Now()
	trafficPublish(c, at, 1, 1)
	s := fixture(at.Add(time.Second))
	*s.Interfaces.Facts = nil
	*s.Counters.Facts = nil
	c.publish(s, s.Counters.Started, s.Counters.Completed)
	trafficPublish(c, at.Add(2*time.Second), 3, 3)
	h := trafficRead(t, c, ID{})
	if len(h.Samples) != 3 || h.Samples[1].Continuity != TrafficInterfaceMissing || h.Samples[1].Totals != nil || h.Samples[2].Delta != nil {
		t.Fatal("disappearance bridged")
	}
	if _, err := c.Traffic(ID{}, "never-observed"); !errors.Is(err, ErrInterfaceNotObserved) {
		t.Fatal(err)
	}
}

func TestTrafficTimingBoundaries(t *testing.T) {
	for name, delay := range map[string]time.Duration{"zero": 0, "backward": -time.Second, "delayed": freshFor + 1, "limit": freshFor} {
		t.Run(name, func(t *testing.T) {
			c := cacheFor(t, nil)
			at := time.Now()
			trafficPublish(c, at, 1, 1)
			trafficPublish(c, at.Add(delay), 2, 2)
			h := trafficRead(t, c, ID{})
			p := h.Samples[len(h.Samples)-1]
			if delay == freshFor {
				if p.Delta == nil {
					t.Fatal("boundary rejected")
				}
				return
			}
			if p.Delta != nil {
				t.Fatal("uncertain timing accepted")
			}
			if delay >= 0 && p.Continuity != TrafficTimingGap {
				t.Fatal(p.Continuity)
			}
		})
	}
	// Independently timestamped counter reads overlap even though completion
	// separation is positive. Do not substitute generation timing.
	c := cacheFor(t, nil)
	at := time.Now()
	s := fixture(at)
	s.Counters.Started = at.Add(-time.Second)
	c.publish(s, at.Add(-time.Second), at)
	s = fixture(at.Add(time.Second))
	s.Counters.Started = at.Add(-time.Nanosecond)
	c.publish(s, at.Add(-time.Nanosecond), at.Add(time.Second))
	if trafficRead(t, c, ID{}).Samples[1].Continuity != TrafficTimingGap {
		t.Fatal("overlap accepted")
	}
}

func TestTrafficUsesCounterReadInterval(t *testing.T) {
	c := cacheFor(t, nil)
	at := time.Now()
	s := fixture(at)
	c.publish(s, at, at.Add(time.Second))
	s = fixture(at.Add(10 * time.Second))
	s.Counters.Started = at.Add(12 * time.Second)
	s.Counters.Completed = at.Add(13 * time.Second)
	c.publish(s, at.Add(10*time.Second), at.Add(15*time.Second))
	p := trafficRead(t, c, ID{}).Samples[1]
	if p.Delta == nil || p.Delta.ElapsedNS != uint64(13*time.Second) || p.InterfaceCompleted != at.Add(10*time.Second) || p.CounterStarted != at.Add(12*time.Second) {
		t.Fatal("generation or interface interval used for counters")
	}
}

func TestTrafficBoundsAndPinnedGeneration(t *testing.T) {
	c := cacheFor(t, nil)
	at := time.Now()
	for n := 0; n < TrafficCapacity; n++ {
		trafficPublish(c, at.Add(time.Duration(n)*time.Second), uint64(n), uint64(n))
	}
	pinned := trafficRead(t, c, ID{})
	for n := TrafficCapacity; n < TrafficCapacity+retained-1; n++ {
		trafficPublish(c, at.Add(time.Duration(n)*time.Second), uint64(n), uint64(n))
	}
	again := trafficRead(t, c, pinned.Observation.ID)
	if !reflect.DeepEqual(pinned.Samples, again.Samples) || len(c.history) != trafficFrames || len(c.generations) != retained {
		t.Fatal("retained history changed or unbounded")
	}
	latest := trafficRead(t, c, ID{})
	if len(latest.Samples) != TrafficCapacity || latest.Samples[0].Generation.Sequence != uint64(retained) || latest.Samples[0].Delta != nil {
		t.Fatal("wrong history clip")
	}
	trafficPublish(c, at.Add(1000*time.Second), 1000, 1000)
	if _, err := c.Traffic(pinned.Observation.ID, "em0"); !errors.Is(err, ErrExpired) {
		t.Fatal("expired selector fell back", err)
	}
	if len(c.history) != trafficFrames {
		t.Fatal("journal grew")
	}
}

func TestTrafficHourWindowAndClockJump(t *testing.T) {
	c := cacheFor(t, nil)
	at := time.Now()
	trafficPublish(c, at, 1, 1)
	trafficPublish(c, at.Add(time.Hour), 2, 2)
	if len(trafficRead(t, c, ID{}).Samples) != 2 {
		t.Fatal("inclusive hour boundary lost")
	}
	trafficPublish(c, at.Add(time.Hour+1), 3, 3)
	h := trafficRead(t, c, ID{})
	if len(h.Samples) != 2 || h.Samples[0].Delta != nil {
		t.Fatal("hour not clipped")
	}
	// A forward jump followed by a backward jump cannot reconnect a line across
	// an excluded future frame, even if the returned timestamps look close.
	trafficPublish(c, at.Add(10*time.Hour), 4, 4)
	trafficPublish(c, at.Add(time.Hour+2), 5, 5)
	h = trafficRead(t, c, ID{})
	if len(h.Samples) != 3 || h.Samples[0].Generation.Sequence != 2 ||
		h.Samples[1].Generation.Sequence != 3 || h.Samples[2].Generation.Sequence != 5 || h.Samples[2].Delta != nil {
		t.Fatal("clock jump bridged")
	}
	// This synthetic Add-based clock shifts wall and monotonic readings
	// together. Conformance's real guest clock step is the regression for their
	// divergence; this unit case checks exact wall-window exclusion/reappearance.
	trafficPublish(c, at.Add(10*time.Hour+time.Second), 6, 6)
	restored := trafficRead(t, c, ID{})
	if len(restored.Samples) != 2 || restored.Samples[0].Generation.Sequence != 4 ||
		restored.Samples[1].Generation.Sequence != 6 || restored.Samples[0].Delta != nil || restored.Samples[1].Delta != nil {
		t.Fatal("excluded future frame did not reappear without a bridged gap")
	}
}

func TestTrafficMalformedAndUnionBounds(t *testing.T) {
	for name, mutate := range map[string]func(*inventory.Snapshot){
		"duplicate-counter": func(s *inventory.Snapshot) { *s.Counters.Facts = append(*s.Counters.Facts, (*s.Counters.Facts)[0]) },
		"duplicate-interface": func(s *inventory.Snapshot) {
			*s.Interfaces.Facts = append(*s.Interfaces.Facts, (*s.Interfaces.Facts)[0])
		},
		"invalid-counter-name":   func(s *inventory.Snapshot) { (*s.Counters.Facts)[0].Name = "bad\x00name" },
		"invalid-interface-name": func(s *inventory.Snapshot) { (*s.Interfaces.Facts)[0].Name = string([]byte{0xff}) },
		"disjoint-union": func(s *inventory.Snapshot) {
			*s.Interfaces.Facts = make([]inventory.Interface, 128)
			*s.Counters.Facts = make([]inventory.Counter, 128)
			for n := 0; n < 128; n++ {
				(*s.Interfaces.Facts)[n].Name = fmt.Sprintf("i%d", n)
				(*s.Counters.Facts)[n].Name = fmt.Sprintf("c%d", n)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := cacheFor(t, nil)
			at := time.Now()
			trafficPublish(c, at, 1, 1)
			s := fixture(at.Add(time.Second))
			mutate(&s)
			c.publish(s, s.Counters.Started, s.Counters.Completed)
			p := trafficRead(t, c, ID{}).Samples[1]
			if p.Delta != nil || (p.CounterStatus == inventory.Ready && p.InterfaceStatus == inventory.Ready) {
				t.Fatal("malformed frame accepted")
			}
			if len(c.history[1].points) > 128 {
				t.Fatal("union bound exceeded")
			}
		})
	}
}

func TestTrafficChurnDoesNotBuildUnboundedRegistry(t *testing.T) {
	c := cacheFor(t, nil)
	at := time.Now()
	for n := 0; n < trafficFrames+100; n++ {
		s := fixture(at.Add(time.Duration(n) * time.Second))
		name := fmt.Sprintf("em%d", n)
		(*s.Interfaces.Facts)[0].Name, (*s.Counters.Facts)[0].Name = name, name
		c.publish(s, s.Counters.Started, s.Counters.Completed)
	}
	if len(c.history) != trafficFrames {
		t.Fatal("unbounded journal")
	}
	for _, frame := range c.history {
		if len(frame.points) != 1 {
			t.Fatal("remembered absent interfaces")
		}
	}
	if _, err := c.Traffic(ID{}, "em0"); !errors.Is(err, ErrInterfaceNotObserved) {
		t.Fatal("name retained forever")
	}
}

func TestTrafficMaximumPopulationAndAllRetainedWindows(t *testing.T) {
	c := cacheFor(t, nil)
	at := time.Now()
	windows := make(map[ID][]TrafficSample)
	for n := 0; n < trafficFrames+20; n++ {
		s := fixture(at.Add(time.Duration(n) * 10 * time.Second))
		*s.Interfaces.Facts = make([]inventory.Interface, 128)
		*s.Counters.Facts = make([]inventory.Counter, 128)
		for index := 0; index < 128; index++ {
			name := fmt.Sprintf("em%d", index)
			mtu := uint32(1500)
			(*s.Interfaces.Facts)[index] = inventory.Interface{Name: name, Index: uint32(index + 1), MTU: &mtu}
			(*s.Counters.Facts)[index] = inventory.Counter{Name: name, MTU: mtu, ReceivedBytes: uint64(n), SentBytes: uint64(n)}
		}
		c.publish(s, s.Counters.Started, s.Counters.Completed)
		h := trafficRead(t, c, ID{})
		windows[h.Observation.ID] = h.Samples
	}
	if len(c.history) != trafficFrames {
		t.Fatal("frame bound lost")
	}
	for _, frame := range c.history {
		if len(frame.points) != 128 {
			t.Fatal("population lost")
		}
	}
	for _, v := range c.generations {
		h := trafficRead(t, c, v.ID)
		if len(h.Samples) != TrafficCapacity || !reflect.DeepEqual(h.Samples, windows[v.ID]) {
			t.Fatal("retained window changed at maximum population")
		}
	}
	for index := 0; index < 128; index++ {
		h, err := c.Traffic(ID{}, fmt.Sprintf("em%d", index))
		if err != nil || len(h.Samples) != TrafficCapacity {
			t.Fatal("interface lost", err)
		}
	}
}

func TestTrafficSourceAndReaderOwnership(t *testing.T) {
	c := cacheFor(t, nil)
	at := time.Now()
	s := fixture(at)
	c.publish(s, at, at)
	trafficPublish(c, at.Add(time.Second), math.MaxUint64, 20)
	(*s.Counters.Facts)[0].ReceivedBytes = 0
	*(*s.Interfaces.Facts)[0].MTU = 1
	h := trafficRead(t, c, ID{})
	original := trafficRead(t, c, ID{})
	h.Samples[0].Totals.Received = 0
	h.Samples[0].Identity.MTU = 1
	h.Samples[1].Delta.Received = 0
	h.Observation.OS.Facts.Name = "changed"
	again := trafficRead(t, c, ID{})
	if !reflect.DeepEqual(original.Samples, again.Samples) || again.Observation.OS.Facts.Name != "OpenBSD" {
		t.Fatal("mutable alias")
	}
}

func TestTrafficConcurrentPublicationAndReads(t *testing.T) {
	c := cacheFor(t, nil)
	at := time.Now()
	trafficPublish(c, at, 1, 1)
	var wg sync.WaitGroup
	for n := 0; n < 8; n++ {
		wg.Go(func() {
			for k := 0; k < 50; k++ {
				h := trafficRead(t, c, ID{})
				h.Samples[0].Totals.Received = 0
				h.Samples[0].Identity.Index = 999
			}
		})
	}
	for n := 1; n <= 50; n++ {
		trafficPublish(c, at.Add(time.Duration(n)*time.Second), uint64(n+1), uint64(n+1))
	}
	wg.Wait()
	if trafficRead(t, c, ID{}).Samples[0].Totals.Received != 1 {
		t.Fatal("reader changed cache")
	}
}

func TestTrafficPendingRestartAndInvalidSelector(t *testing.T) {
	c := cacheFor(t, nil)
	if _, err := c.Traffic(ID{}, "em0"); !errors.Is(err, ErrPending) {
		t.Fatal(err)
	}
	at := time.Now()
	trafficPublish(c, at, 1, 1)
	id := trafficRead(t, c, ID{}).Observation.ID
	other := cacheFor(t, nil)
	if _, err := other.Traffic(id, "em0"); !errors.Is(err, ErrExpired) {
		t.Fatal(err)
	}
	for _, name := range []string{"", "bad\x00name", string([]byte{0xff})} {
		if _, err := c.Traffic(ID{}, name); !errors.Is(err, ErrInterfaceNotObserved) {
			t.Fatal(err)
		}
	}
	firstFailure := cacheFor(t, nil)
	firstFailure.publish(failedSnapshot(inventory.Timeout, at, at), at, at)
	if _, err := firstFailure.Traffic(ID{}, "em0"); !errors.Is(err, ErrInterfaceNotObserved) {
		t.Fatal("failure invented interface")
	}
}

func FuzzTrafficDifference(f *testing.F) {
	f.Add(uint64(0), uint64(math.MaxUint64), uint64(5), uint64(5), int64(time.Second), int64(0), false)
	f.Add(uint64(10), uint64(9), uint64(2), uint64(3), int64(time.Second), int64(0), false)
	f.Add(uint64(0), uint64(0), uint64(0), uint64(0), int64(0), int64(0), true)
	f.Fuzz(func(t *testing.T, beforeRX, afterRX, beforeTX, afterTX uint64, elapsed, overlap int64, changed bool) {
		at := time.Unix(0, 0)
		identity := TrafficIdentity{1, 1500, 0, 1}
		previous := TrafficSample{CounterStatus: inventory.Ready, InterfaceStatus: inventory.Ready, CounterStarted: at, CounterCompleted: at, Identity: &identity, Totals: &TrafficTotals{beforeRX, beforeTX}}
		other := identity
		if changed {
			other.Index++
		}
		current := TrafficSample{CounterStatus: inventory.Ready, InterfaceStatus: inventory.Ready, CounterStarted: at.Add(time.Duration(overlap)), CounterCompleted: at.Add(time.Duration(elapsed)), Identity: &other, Totals: &TrafficTotals{afterRX, afterTX}}
		reason, delta := trafficDifference(previous, current)
		eligible := !changed && elapsed > 0 && elapsed <= int64(freshFor) && overlap >= 0 && overlap <= elapsed && afterRX >= beforeRX && afterTX >= beforeTX
		if (delta != nil) != eligible {
			t.Fatal("eligibility violated", reason)
		}
		if delta != nil && (reason != TrafficContinuous || delta.Received != afterRX-beforeRX || delta.Sent != afterTX-beforeTX || delta.ElapsedNS != uint64(elapsed)) {
			t.Fatal("arithmetic violated")
		}
	})
}
