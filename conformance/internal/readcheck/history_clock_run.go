// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"math/big"
	"reflect"
	"time"
)

const historyClockFixture = "/home/arxwall-conformance/clock-fixture"

func clockTotalsAndClues(a, b object) bool {
	if !sameClues(a["identity"], b["identity"]) || !bytesPair(a["totals"]) || !bytesPair(b["totals"]) {
		return false
	}
	for _, key := range []string{"received_bytes", "sent_bytes"} {
		x, _ := new(big.Int).SetString(text(obj(a["totals"])[key]), 10)
		y, _ := new(big.Int).SetString(text(obj(b["totals"])[key]), 10)
		if y.Cmp(x) < 0 {
			return false
		}
	}
	return true
}

func clockReadyGap(p object) bool {
	return p["counter_status"] == "ready" && p["interface_status"] == "ready" &&
		p["continuity"] == "timing-gap" && p["delta"] == nil &&
		!timeValue(p["counter_started"]).After(timeValue(p["counter_completed"])) &&
		!timeValue(p["interface_started"]).After(timeValue(p["interface_completed"]))
}

// Each old point is demonstrably future-dated relative to the new selected
// publication. Exactly the first next generation must be visible, with no slope.
func backwardClockHistory(before, after object) bool {
	old, oe := history(before, "lo0", generation(before))
	points, pe := history(after, "lo0", generation(after))
	if oe != nil || pe != nil || len(points) != 1 || generation(after) != nextHistoryGeneration(generation(before)) {
		return false
	}
	p := points[0]
	end := timeValue(obj(after["observation"])["completed"])
	for _, previous := range old {
		if !timeValue(previous["counter_completed"]).After(end) {
			return false
		}
	}
	return p["generation"] == generation(after) && clockReadyGap(p) &&
		clockTotalsAndClues(old[len(old)-1], p) &&
		timeValue(p["counter_completed"]).Before(timeValue(old[len(old)-1]["counter_completed"]).Add(-time.Minute))
}

// Restoration can make the previously excluded original frames eligible again.
// Require both exact prefixes in generation order, not an invented empty window.
func restoredClockHistory(original, shifted, restored object) bool {
	old, oe := history(original, "lo0", generation(original))
	middle, me := history(shifted, "lo0", generation(shifted))
	points, pe := history(restored, "lo0", generation(restored))
	if oe != nil || me != nil || pe != nil || len(points) != len(old)+len(middle)+1 ||
		generation(restored) != nextHistoryGeneration(generation(shifted)) ||
		!reflect.DeepEqual(old, points[:len(old)]) || !reflect.DeepEqual(middle, points[len(old):len(points)-1]) {
		return false
	}
	p := points[len(points)-1]
	return p["generation"] == generation(restored) && clockReadyGap(p) &&
		clockTotalsAndClues(middle[len(middle)-1], p) &&
		timeValue(p["counter_completed"]).Sub(timeValue(middle[len(middle)-1]["counter_completed"])) > 30*time.Second
}

func (s *suite) clockTransition(a *client, core *service, before object, action string) (object, error) {
	stage := s.stage
	s.stage = stage + "/idle-predecessor"
	idle, e := api(a, s.ctx, "/api/v1/observations/current", 200)
	if e != nil || !summary(idle) || generation(idle) != generation(before) || obj(idle["observation"])["collecting"] != false {
		return nil, errContract
	}
	s.stage = stage + "/owned-short-suspension"
	resume, e := s.pauseOwnedHistoryCore(core, 0)
	if e != nil {
		return nil, e
	}
	defer resume()
	if action != "change" && action != "restore" {
		return nil, errContract
	}
	s.stage = stage + "/fixed-guest-clock-transition"
	out, ok := command(s.ctx, historyClockFixture, action)
	if !ok || len(out) != 0 || !s.historyProcessState(core, true) || !s.historyNoChildren(core) {
		return nil, errContract
	}
	s.stage = stage
	v, e := s.faultNativeResume(a, generation(before), resume)
	if e != nil || !s.historyProcessState(core, false) || !s.mtuNativeIdentity(v, 32768) {
		return nil, errContract
	}
	return v, nil
}

func (s *suite) faultClock(a, b *client, dir string, core *service) (ok bool) {
	defer func() {
		// Fixed owned-clock restoration must still be attempted if the suite's
		// normal controller context expired. This grants no selectable time.
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		out, restored := command(cleanup, historyClockFixture, "restore")
		if !restored || len(out) != 0 {
			s.stage, ok = "history-native-clock-fixture-restoration", false
		}
	}()
	s.stage = "history-native-backward-clock-first-gap-and-future-frame-exclusion"
	current, e := api(a, s.ctx, "/api/v1/observations/current", 200)
	if e != nil {
		return false
	}
	before, e := s.faultNative(a, generation(current))
	if e != nil {
		return false
	}
	changed, e := s.clockTransition(a, core, before, "change")
	if e != nil || !backwardClockHistory(before, changed) || !s.mtuViews(a, b, dir, changed) || !s.mtuViews(a, b, dir, before) {
		return false
	}
	s.pass(s.stage)
	s.stage = "history-native-backward-clock-continuous-with-pinned-original-views"
	continuous, e := s.faultNative(a, generation(changed))
	if e != nil || !s.mtuContinuousViews(a, b, dir, changed, continuous, 32768) ||
		!s.mtuViews(a, b, dir, changed) || !s.mtuViews(a, b, dir, before) {
		return false
	}
	s.pass(s.stage)
	s.stage = "history-native-clock-restoration-gap-and-original-frame-reappearance"
	current, e = api(a, s.ctx, "/api/v1/observations/current", 200)
	if e != nil || !summary(current) || obj(current["observation"])["collecting"] != false {
		return false
	}
	previous, e := api(a, s.ctx, historyPath("lo0", generation(current)), 200)
	if e != nil || generation(previous) != generation(continuous) && !mtuHistoryContinuous(continuous, previous, 32768) {
		return false
	}
	restored, e := s.clockTransition(a, core, previous, "restore")
	if e != nil || !restoredClockHistory(before, previous, restored) || !s.mtuViews(a, b, dir, restored) ||
		!s.mtuViews(a, b, dir, previous) || !s.mtuViews(a, b, dir, before) {
		return false
	}
	s.pass(s.stage)
	s.stage = "history-native-restored-clock-continuous-without-gap-bridge"
	resumed, e := s.faultNative(a, generation(restored))
	if e != nil || !s.mtuContinuousViews(a, b, dir, restored, resumed, 32768) ||
		!s.mtuViews(a, b, dir, restored) || !s.mtuViews(a, b, dir, changed) || !s.mtuViews(a, b, dir, before) {
		return false
	}
	s.pass(s.stage)
	return true
}
