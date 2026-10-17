// SPDX-License-Identifier: BSD-3-Clause
package observation

import (
	"errors"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gonz0w/arxwall-core/internal/inventory"
)

const (
	TrafficCapacity = 360
	TrafficWindow   = time.Hour
	trafficFrames   = TrafficCapacity + retained - 1
)

var ErrInterfaceNotObserved = errors.New("interface not observed in history window")

// TrafficIdentity is an observation clue, not proof of kernel object lifetime.
// Addresses deliberately do not participate in counter continuity.
type TrafficIdentity struct {
	Index, MTU, RoutingDomain, Flags uint32
}
type TrafficTotals struct{ Received, Sent uint64 }

// TrafficDelta is exact arithmetic. ElapsedNS is the separation between counter
// read completions; a consumer may estimate a rate, not assert atomic sampling.
type TrafficDelta struct{ Received, Sent, ElapsedNS uint64 }
type TrafficContinuity string

const (
	TrafficBaseline            TrafficContinuity = "baseline"
	TrafficContinuous          TrafficContinuity = "continuous"
	TrafficCounterReset        TrafficContinuity = "counter-reset"
	TrafficIdentityChanged     TrafficContinuity = "identity-changed"
	TrafficTimingGap           TrafficContinuity = "timing-gap"
	TrafficIdentityUnavailable TrafficContinuity = "identity-unavailable"
	TrafficCounterUnavailable  TrafficContinuity = "counter-unavailable"
	TrafficInterfaceMissing    TrafficContinuity = "interface-missing"
)

type TrafficSample struct {
	Generation                           ID
	CounterStarted, CounterCompleted     time.Time
	InterfaceStarted, InterfaceCompleted time.Time
	CounterStatus, InterfaceStatus       inventory.Status
	Continuity                           TrafficContinuity
	Totals                               *TrafficTotals
	Identity                             *TrafficIdentity
	Delta                                *TrafficDelta
}
type TrafficHistory struct {
	Observation View
	Interface   string
	Samples     []TrafficSample
}
type trafficFrame struct {
	id        ID
	completed time.Time
	base      TrafficSample
	points    map[string]TrafficSample
}

func trafficName(name string) bool {
	if name == "" || len(name) > 256 || !utf8.ValidString(name) {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// appendTraffic runs under the publication lock. Store one bounded journal,
// shared by all retained generations, rather than copying an hour into each.
func (c *Cache) appendTraffic(v View) {
	f := trafficFrame{id: v.ID, completed: v.Completed, base: TrafficSample{
		Generation: v.ID, CounterStarted: v.Counters.AttemptStarted, CounterCompleted: v.Counters.AttemptCompleted,
		InterfaceStarted: v.Interfaces.AttemptStarted, InterfaceCompleted: v.Interfaces.AttemptCompleted,
		CounterStatus: v.Counters.LatestStatus, InterfaceStatus: v.Interfaces.LatestStatus,
	}, points: make(map[string]TrafficSample)}
	identities := make(map[string]*TrafficIdentity)
	if v.Interfaces.LatestStatus == inventory.Ready && v.Interfaces.Facts != nil {
		for _, i := range *v.Interfaces.Facts {
			if !trafficName(i.Name) {
				f.base.InterfaceStatus = inventory.Malformed
				break
			}
			if _, exists := identities[i.Name]; exists {
				f.base.InterfaceStatus = inventory.Malformed
				break
			}
			identities[i.Name] = nil
			if i.Index != 0 && i.MTU != nil && *i.MTU != 0 {
				identities[i.Name] = &TrafficIdentity{i.Index, *i.MTU, i.RoutingDomain, i.Flags}
			}
		}
	}
	if f.base.InterfaceStatus != inventory.Ready {
		clear(identities)
	}
	counters := make(map[string]inventory.Counter)
	if v.Counters.LatestStatus == inventory.Ready && v.Counters.Facts != nil {
		for _, counter := range *v.Counters.Facts {
			if !trafficName(counter.Name) {
				f.base.CounterStatus = inventory.Malformed
				break
			}
			if _, exists := counters[counter.Name]; exists {
				f.base.CounterStatus = inventory.Malformed
				break
			}
			counters[counter.Name] = counter
		}
	}
	if f.base.CounterStatus != inventory.Ready {
		clear(counters)
	}
	for name := range identities {
		f.points[name] = f.base
	}
	for name := range counters {
		f.points[name] = f.base
	}
	// Each native inventory is bounded to 128. A disjoint union is refused rather
	// than choosing arbitrary interfaces or growing across interface churn.
	if len(f.points) > 128 {
		clear(f.points)
		f.base.CounterStatus, f.base.InterfaceStatus = inventory.LimitExceeded, inventory.LimitExceeded
	}
	for name := range f.points {
		p := f.base
		p.Identity = identities[name]
		if counter, ok := counters[name]; ok {
			p.Totals = &TrafficTotals{counter.ReceivedBytes, counter.SentBytes}
			if p.Identity != nil && p.Identity.MTU != counter.MTU {
				p.Identity = nil
			}
		}
		p.Continuity = trafficGap(p)
		if p.Continuity == TrafficBaseline && len(c.history) != 0 {
			previous, exists := c.history[len(c.history)-1].points[name]
			if exists {
				p.Continuity, p.Delta = trafficDifference(previous, p)
			}
		}
		f.points[name] = p
	}
	if len(c.history) == trafficFrames {
		copy(c.history, c.history[1:])
		c.history = c.history[:trafficFrames-1]
	}
	c.history = append(c.history, f)
}

func trafficGap(p TrafficSample) TrafficContinuity {
	if p.CounterStatus != inventory.Ready {
		return TrafficCounterUnavailable
	}
	if p.InterfaceStatus != inventory.Ready {
		return TrafficIdentityUnavailable
	}
	if p.Totals == nil {
		return TrafficInterfaceMissing
	}
	if p.Identity == nil {
		return TrafficIdentityUnavailable
	}
	return TrafficBaseline
}

func trafficDifference(previous, current TrafficSample) (TrafficContinuity, *TrafficDelta) {
	if gap := trafficGap(current); gap != TrafficBaseline {
		return gap, nil
	}
	if trafficGap(previous) != TrafficBaseline {
		return TrafficBaseline, nil
	}
	if *previous.Identity != *current.Identity {
		return TrafficIdentityChanged, nil
	}
	elapsed := current.CounterCompleted.Sub(previous.CounterCompleted)
	if elapsed <= 0 || elapsed > freshFor || current.CounterStarted.Before(previous.CounterCompleted) ||
		current.CounterCompleted.Before(current.CounterStarted) || previous.CounterCompleted.Before(previous.CounterStarted) {
		return TrafficTimingGap, nil
	}
	if current.Totals.Received < previous.Totals.Received || current.Totals.Sent < previous.Totals.Sent {
		return TrafficCounterReset, nil
	}
	return TrafficContinuous, &TrafficDelta{
		current.Totals.Received - previous.Totals.Received,
		current.Totals.Sent - previous.Totals.Sent, uint64(elapsed),
	}
}

// Traffic reads only cached data. The selected generation must still be retained;
// later publications cannot enter its window. Facts from failed attempts are
// never repeated as fresh totals. Returned pointers belong solely to the caller.
func (c *Cache) Traffic(id ID, name string) (TrafficHistory, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, err := c.readLocked(id)
	result := TrafficHistory{Observation: v, Interface: name}
	if err != nil {
		return result, err
	}
	if !trafficName(name) {
		return result, ErrInterfaceNotObserved
	}
	end := 0
	for end < len(c.history) && c.history[end].id.Sequence <= v.ID.Sequence {
		end++
	}
	start := max(0, end-TrafficCapacity)
	observed := false
	// This public window follows serialized wall timestamps. Comparing two
	// time.Now values directly would prefer their monotonic readings and retain
	// future-dated frames after CLOCK_REALTIME moves backward.
	wallEnd := v.Completed.UTC()
	for _, frame := range c.history[start:end] {
		// Clock changes can shorten a window; future-dated samples are excluded.
		wallCompleted := frame.completed.UTC()
		if wallCompleted.After(wallEnd) || wallCompleted.Before(wallEnd.Add(-TrafficWindow)) {
			continue
		}
		p, exists := frame.points[name]
		if exists {
			observed = true
		} else if observed {
			p = frame.base
			p.Continuity = trafficGap(p)
		} else {
			continue
		}
		p.Totals, p.Identity, p.Delta = clonePointer(p.Totals), clonePointer(p.Identity), clonePointer(p.Delta)
		// Do not expose a slope whose predecessor lies outside this returned view.
		if len(result.Samples) == 0 || result.Samples[len(result.Samples)-1].Generation.Sequence+1 != p.Generation.Sequence {
			p.Delta = nil
			if p.Continuity == TrafficContinuous {
				p.Continuity = TrafficBaseline
			}
		}
		result.Samples = append(result.Samples, p)
	}
	if !observed {
		return TrafficHistory{}, ErrInterfaceNotObserved
	}
	return result, nil
}
