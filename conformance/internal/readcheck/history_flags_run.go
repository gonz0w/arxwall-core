// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"math/big"
	"reflect"
	"strconv"
	"strings"
	"time"
)

const historyFlagsFixture = "/home/arxwall-conformance/flags-fixture"
const historyFlagsOracle = "/home/arxwall-conformance/flags-oracle"
const originalHistoryFlags = 32841
const changedHistoryFlags = 32845

// OpenBSD ifconfig publishes common | (extended << 16). Read both kernel
// values independently; neither masking the public field nor guessing its high
// bits establishes native identity parity.
func nativeFlags(data []byte) (int, bool) {
	if len(data) > 128 {
		return 0, false
	}
	frame := strings.Split(string(data), "\n")
	if len(frame) != 4 || frame[0] != "ARXWALL-FLAGS-2" || frame[3] != "" {
		return 0, false
	}
	values := [2]uint64{}
	for i := range values {
		value, e := strconv.ParseUint(frame[i+1], 10, 16)
		if e != nil || strconv.FormatUint(value, 10) != frame[i+1] {
			return 0, false
		}
		values[i] = value
	}
	return int(values[0] | values[1]<<16), true
}
func (s *suite) flagsRead(want int) bool {
	data, ok := commandAs(s.ctx, pfUser, historyFlagsOracle)
	flags, valid := nativeFlags(data)
	return ok && valid && flags&65535 == want
}
func flagsClue(v any, want int) bool {
	flags, ok := integer(obj(v)["flags"], 1<<32-1)
	return identity(v) && ok && flags&65535 == want
}
func flagsKernelIdentity(v object, flags, want int) bool {
	points, e := history(v, "lo0", generation(v))
	if e != nil || flags < 0 || uint64(flags) > 1<<32-1 || !flagsClue(points[len(points)-1]["identity"], want) {
		return false
	}
	actual, ok := integer(obj(points[len(points)-1]["identity"])["flags"], 1<<32-1)
	return ok && actual == flags
}

func flagsHistoryGap(before, after object, oldFlags, newFlags int) bool {
	old, oe := history(before, "lo0", generation(before))
	points, pe := history(after, "lo0", generation(after))
	if oe != nil || pe != nil || !(oldFlags == originalHistoryFlags && newFlags == changedHistoryFlags || oldFlags == changedHistoryFlags && newFlags == originalHistoryFlags) || len(points) != len(old)+1 || generation(after) != nextHistoryGeneration(generation(before)) || !reflect.DeepEqual(old, points[:len(old)]) {
		return false
	}
	a, b := old[len(old)-1], points[len(points)-1]
	if a["generation"] != generation(before) || b["generation"] != generation(after) || a["counter_status"] != "ready" || b["counter_status"] != "ready" || a["interface_status"] != "ready" || b["interface_status"] != "ready" || !flagsClue(a["identity"], oldFlags) || !flagsClue(b["identity"], newFlags) || !mtuClue(a["identity"], 32768) || !mtuClue(b["identity"], 32768) || !bytesPair(a["totals"]) || !bytesPair(b["totals"]) || b["continuity"] != "identity-changed" || b["delta"] != nil {
		return false
	}
	for _, key := range []string{"index", "routing_domain", "mtu"} {
		if obj(a["identity"])[key] != obj(b["identity"])[key] {
			return false
		}
	}
	oldCombined, _ := integer(obj(a["identity"])["flags"], 1<<32-1)
	newCombined, _ := integer(obj(b["identity"])["flags"], 1<<32-1)
	if oldCombined^newCombined != 4 {
		return false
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
func flagsHistoryContinuous(before, after object, want int) bool {
	old, oe := history(before, "lo0", generation(before))
	points, pe := history(after, "lo0", generation(after))
	if oe != nil || pe != nil || len(points) <= len(old) || !flagsClue(old[len(old)-1]["identity"], want) || !mtuHistoryContinuous(before, after, 32768) || !reflect.DeepEqual(old, points[:len(old)]) {
		return false
	}
	for i := len(old); i < len(points); i++ {
		if points[i]["generation"] != nextHistoryGeneration(text(points[i-1]["generation"])) || !flagsClue(points[i]["identity"], want) || !continuousPair(points[i-1], points[i]) {
			return false
		}
	}
	return true
}
func (s *suite) flagsNativeIdentity(v object, want int) bool {
	data, ok := commandAs(s.ctx, pfUser, historyFlagsOracle)
	flags, valid := nativeFlags(data)
	return ok && valid && flagsKernelIdentity(v, flags, want) && s.mtuNativeIdentity(v, 32768)
}

func (s *suite) flagsViews(a, b *client, dir string, v object) bool {
	raw, e := s.faultCounterPage(a, generation(v))
	return e == nil && historyCounterSource(v, raw) && s.faultCompare(a, b, dir, v)
}
func (s *suite) flagsContinuousViews(a, b *client, dir string, before, after object, want int) bool {
	if !flagsHistoryContinuous(before, after, want) {
		return false
	}
	old, _ := history(before, "lo0", generation(before))
	points, _ := history(after, "lo0", generation(after))
	for i := len(old); i < len(points); i++ {
		v, e := api(a, s.ctx, historyPath("lo0", text(points[i]["generation"])), 200)
		if e != nil || !s.rawCounterOracle(a, points[:i+1], "lo0") || !s.flagsViews(a, b, dir, v) {
			return false
		}
	}
	return true
}
func (s *suite) flagsTransition(a *client, core *service, before object, action string, want int) (object, error) {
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
	expectedOld := originalHistoryFlags
	if action == "restore" {
		expectedOld = changedHistoryFlags
	}
	if !s.historyNoChildren(core) || !s.flagsNativeIdentity(before, expectedOld) {
		return nil, errContract
	}

	s.stage = stage + "/fixed-native-flags-transition"
	if action != "change" && action != "restore" {
		return nil, errContract
	}
	out, ok := command(s.ctx, historyFlagsFixture, action)
	if !ok || len(out) != 0 || !s.historyProcessState(core, true) || !s.historyNoChildren(core) || !s.flagsRead(want) {
		return nil, errContract
	}
	// The mutation precedes the lower read while this explicitly owned Core is
	// stopped; resume only inside the independently bracketed exact publication.
	s.stage = stage
	v, e := s.faultNativeResume(a, generation(before), resume)
	if e != nil || !s.historyProcessState(core, false) || !s.flagsNativeIdentity(v, want) {
		return nil, errContract
	}
	return v, nil
}
func (s *suite) faultFlags(a, b *client, dir string, core *service) (ok bool) {
	defer func() {
		out, restored := command(s.ctx, historyFlagsFixture, "restore")
		if !restored || len(out) != 0 {
			s.stage, ok = "history-native-flags-fixture-restoration", false
		}
	}()
	s.stage = "history-native-flags-change-exact-first-identity-gap"
	current, e := api(a, s.ctx, "/api/v1/observations/current", 200)
	if e != nil {
		return false
	}
	before, e := s.faultNative(a, generation(current))
	if e != nil {
		return false
	}
	changed, e := s.flagsTransition(a, core, before, "change", changedHistoryFlags)
	if e != nil || !flagsHistoryGap(before, changed, originalHistoryFlags, changedHistoryFlags) || !s.flagsViews(a, b, dir, changed) || !s.flagsViews(a, b, dir, before) {
		return false
	}
	s.pass(s.stage)
	s.stage = "history-native-changed-flags-continuous-deltas-and-pinned-views"
	continuous, e := s.faultNative(a, generation(changed))
	if e != nil || !s.flagsNativeIdentity(continuous, changedHistoryFlags) || !s.flagsContinuousViews(a, b, dir, changed, continuous, changedHistoryFlags) || !s.flagsViews(a, b, dir, changed) || !s.flagsViews(a, b, dir, before) {
		return false
	}
	s.pass(s.stage)
	s.stage = "history-native-flags-restoration-gap-and-continuous-resumption"
	current, e = api(a, s.ctx, "/api/v1/observations/current", 200)
	if e != nil || !summary(current) || obj(current["observation"])["collecting"] != false {
		return false
	}
	previous, e := api(a, s.ctx, historyPath("lo0", generation(current)), 200)
	if e != nil || generation(previous) != generation(continuous) && !flagsHistoryContinuous(continuous, previous, changedHistoryFlags) {
		return false
	}
	restored, e := s.flagsTransition(a, core, previous, "restore", originalHistoryFlags)
	if e != nil || generation(previous) != generation(continuous) && !s.flagsContinuousViews(a, b, dir, continuous, previous, changedHistoryFlags) || !flagsHistoryGap(previous, restored, changedHistoryFlags, originalHistoryFlags) || !s.flagsViews(a, b, dir, restored) || !s.flagsViews(a, b, dir, previous) {
		return false
	}
	resumed, e := s.faultNative(a, generation(restored))
	if e != nil || !s.flagsNativeIdentity(resumed, originalHistoryFlags) || !s.flagsContinuousViews(a, b, dir, restored, resumed, originalHistoryFlags) || !s.flagsViews(a, b, dir, restored) || !s.flagsViews(a, b, dir, changed) || !s.flagsViews(a, b, dir, before) {
		return false
	}
	s.pass(s.stage)
	return true
}
