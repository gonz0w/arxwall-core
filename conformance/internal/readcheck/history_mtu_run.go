// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"math/big"
	"reflect"
	"time"
)

const historyMTUFixture = "/home/arxwall-conformance/mtu-fixture"

func mtuClue(v any, want int) bool {
	mtu, ok := integer(obj(v)["mtu"], 1<<32-1)
	return identity(v) && ok && mtu == want
}
func mtuHistoryGap(before, after object, oldMTU, newMTU int) bool {
	old, oe := history(before, "lo0", generation(before))
	points, pe := history(after, "lo0", generation(after))
	if oe != nil || pe != nil || oldMTU == newMTU || len(points) != len(old)+1 || generation(after) != nextHistoryGeneration(generation(before)) || !reflect.DeepEqual(old, points[:len(old)]) {
		return false
	}
	a, b := old[len(old)-1], points[len(points)-1]
	if a["generation"] != generation(before) || b["generation"] != generation(after) || a["counter_status"] != "ready" || b["counter_status"] != "ready" || a["interface_status"] != "ready" || b["interface_status"] != "ready" || !mtuClue(a["identity"], oldMTU) || !mtuClue(b["identity"], newMTU) || !bytesPair(a["totals"]) || !bytesPair(b["totals"]) || b["continuity"] != "identity-changed" || b["delta"] != nil {
		return false
	}
	for _, key := range []string{"index", "routing_domain", "flags"} {
		if obj(a["identity"])[key] != obj(b["identity"])[key] {
			return false
		}
	}
	previous, current := timeValue(a["counter_completed"]), timeValue(b["counter_completed"])
	elapsed := current.Sub(previous)
	if elapsed <= 0 || elapsed > 30*time.Second || timeValue(b["counter_started"]).Before(previous) || timeValue(a["counter_started"]).After(previous) || timeValue(b["counter_started"]).After(current) {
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
func mtuHistoryContinuous(before, after object, want int) bool {
	old, oe := history(before, "lo0", generation(before))
	points, pe := history(after, "lo0", generation(after))
	if oe != nil || pe != nil || len(points) <= len(old) || !mtuClue(old[len(old)-1]["identity"], want) || !reflect.DeepEqual(old, points[:len(old)]) {
		return false
	}
	for i := len(old); i < len(points); i++ {
		if points[i]["generation"] != nextHistoryGeneration(text(points[i-1]["generation"])) || !mtuClue(points[i]["identity"], want) || !continuousPair(points[i-1], points[i]) {
			return false
		}
	}
	return true
}
func mtuKernelIdentity(v object, rows []kernelCounter, want int) bool {
	points, e := history(v, "lo0", generation(v))
	if e != nil || !mtuClue(points[len(points)-1]["identity"], want) {
		return false
	}
	index, _ := integer(obj(points[len(points)-1]["identity"])["index"], 1<<32-1)
	found := false
	for _, row := range rows {
		if row.Name == "lo0" {
			if found || row.MTU != want || row.Index != index {
				return false
			}
			found = true
		}
	}
	return found
}
func (s *suite) mtuNativeIdentity(v object, want int) bool {
	data, ok := commandAs(s.ctx, pfUser, "/home/arxwall-conformance/counter-oracle")
	rows, valid := counterOracle(data)
	return ok && valid && mtuKernelIdentity(v, rows, want)
}
func (s *suite) mtuViews(a, b *client, dir string, v object) bool {
	raw, e := s.faultCounterPage(a, generation(v))
	return e == nil && historyCounterSource(v, raw) && s.faultCompare(a, b, dir, v)
}
func (s *suite) mtuContinuousViews(a, b *client, dir string, before, after object, want int) bool {
	if !mtuHistoryContinuous(before, after, want) {
		return false
	}
	old, _ := history(before, "lo0", generation(before))
	points, _ := history(after, "lo0", generation(after))
	for i := len(old); i < len(points); i++ {
		v, e := api(a, s.ctx, historyPath("lo0", text(points[i]["generation"])), 200)
		if e != nil || !s.rawCounterOracle(a, points[:i+1], "lo0") || !s.mtuViews(a, b, dir, v) {
			return false
		}
	}
	return true
}
func (s *suite) mtuTransition(a *client, core *service, before object, action string, want int) (object, error) {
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
	s.stage = stage + "/held-predecessor-identity"
	expectedOld := 32768
	if action == "restore" {
		expectedOld = 16384
	}
	if !s.historyNoChildren(core) || !s.mtuNativeIdentity(before, expectedOld) {
		return nil, errContract
	}

	s.stage = stage + "/fixed-native-mtu-transition"
	if action != "change" && action != "restore" {
		return nil, errContract
	}
	out, ok := command(s.ctx, historyMTUFixture, action)
	if !ok || len(out) != 0 || !s.historyProcessState(core, true) || !s.historyNoChildren(core) {
		return nil, errContract
	}
	// The mutation precedes the lower read while this explicitly owned Core is
	// stopped; resume only inside the independently bracketed exact publication.
	s.stage = stage
	v, e := s.faultNativeResume(a, generation(before), resume)
	if e != nil || !s.historyProcessState(core, false) || !s.mtuNativeIdentity(v, want) {
		return nil, errContract
	}
	return v, nil
}
func (s *suite) faultMTU(a, b *client, dir string, core *service) (ok bool) {
	defer func() {
		out, restored := command(s.ctx, historyMTUFixture, "restore")
		if !restored || len(out) != 0 {
			s.stage, ok = "history-native-mtu-fixture-restoration", false
		}
	}()
	s.stage = "history-native-mtu-change-exact-first-identity-gap"
	current, e := api(a, s.ctx, "/api/v1/observations/current", 200)
	if e != nil {
		return false
	}
	before, e := s.faultNative(a, generation(current))
	if e != nil {
		return false
	}
	changed, e := s.mtuTransition(a, core, before, "change", 16384)
	if e != nil || !mtuHistoryGap(before, changed, 32768, 16384) || !s.mtuViews(a, b, dir, changed) || !s.mtuViews(a, b, dir, before) {
		return false
	}
	s.pass(s.stage)
	s.stage = "history-native-changed-mtu-continuous-deltas-and-pinned-views"
	continuous, e := s.faultNative(a, generation(changed))
	if e != nil || !s.mtuNativeIdentity(continuous, 16384) || !s.mtuContinuousViews(a, b, dir, changed, continuous, 16384) || !s.mtuViews(a, b, dir, changed) || !s.mtuViews(a, b, dir, before) {
		return false
	}
	s.pass(s.stage)
	s.stage = "history-native-mtu-restoration-gap-and-continuous-resumption"
	current, e = api(a, s.ctx, "/api/v1/observations/current", 200)
	if e != nil || !summary(current) || obj(current["observation"])["collecting"] != false {
		return false
	}
	previous, e := api(a, s.ctx, historyPath("lo0", generation(current)), 200)
	if e != nil || generation(previous) != generation(continuous) && !mtuHistoryContinuous(continuous, previous, 16384) {
		return false
	}
	restored, e := s.mtuTransition(a, core, previous, "restore", 32768)
	if e != nil || generation(previous) != generation(continuous) && !s.mtuContinuousViews(a, b, dir, continuous, previous, 16384) || !mtuHistoryGap(previous, restored, 16384, 32768) || !s.mtuViews(a, b, dir, restored) || !s.mtuViews(a, b, dir, previous) {
		return false
	}
	resumed, e := s.faultNative(a, generation(restored))
	if e != nil || !s.mtuNativeIdentity(resumed, 32768) || !s.mtuContinuousViews(a, b, dir, restored, resumed, 32768) || !s.mtuViews(a, b, dir, restored) || !s.mtuViews(a, b, dir, changed) || !s.mtuViews(a, b, dir, before) {
		return false
	}
	s.pass(s.stage)
	return true
}
