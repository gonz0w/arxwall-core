// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"net/url"
	"reflect"
)

const recreationFixture = "/home/arxwall-conformance/recreation-fixture"
const recreationName = "lo1"

func missingNativeHistoryPoint(p object) bool {
	for _, k := range []string{"totals", "identity", "delta"} {
		value, present := p[k]
		if !present || value != nil {
			return false
		}
	}
	return p["counter_status"] == "ready" && p["interface_status"] == "ready" && p["continuity"] == "interface-missing"
}
func zeroNativeHistoryPoint(p object) bool {
	return p["counter_status"] == "ready" && p["interface_status"] == "ready" && identity(p["identity"]) && bytesPair(p["totals"]) && obj(p["totals"])["received_bytes"] == "0" && obj(p["totals"])["sent_bytes"] == "0"
}
func recreationAppend(before, after object, mode string) bool {
	old, oe := history(before, recreationName, generation(before))
	points, pe := history(after, recreationName, generation(after))
	if oe != nil || pe != nil || len(points) <= len(old) || !reflect.DeepEqual(old, points[:len(old)]) || points[len(points)-1]["generation"] != generation(after) {
		return false
	}
	for i := len(old); i < len(points); i++ {
		p := points[i]
		if p["generation"] != nextHistoryGeneration(text(points[i-1]["generation"])) {
			return false
		}
		switch mode {
		case "missing", "disappearance":
			if mode == "disappearance" && (len(points) != len(old)+1 || !zeroNativeHistoryPoint(points[i-1])) {
				return false
			}
			if !missingNativeHistoryPoint(p) {
				return false
			}
		case "baseline":
			if len(points) != len(old)+1 || !missingNativeHistoryPoint(points[i-1]) || !zeroNativeHistoryPoint(p) || p["continuity"] != "baseline" || p["delta"] != nil {
				return false
			}
		case "continuous":
			if !zeroNativeHistoryPoint(p) || !zeroNativeHistoryPoint(points[i-1]) || !continuousPair(points[i-1], p) {
				return false
			}
		default:
			return false
		}
	}
	return true
}
func recreationFirst(v object, predecessor string) bool {
	points, e := history(v, recreationName, generation(v))
	return e == nil && generation(v) == nextHistoryGeneration(predecessor) && len(points) == 1 && points[0]["generation"] == generation(v) && zeroNativeHistoryPoint(points[0]) && points[0]["continuity"] == "baseline" && points[0]["delta"] == nil
}
func recreationKernel(v object, rows []kernelCounter, present bool) bool {
	points, e := history(v, recreationName, generation(v))
	if e != nil {
		return false
	}
	p := points[len(points)-1]
	if !present && !missingNativeHistoryPoint(p) || present && !zeroNativeHistoryPoint(p) {
		return false
	}
	found := false
	for _, row := range rows {
		if row.Name != recreationName {
			continue
		}
		index, ok := integer(obj(p["identity"])["index"], 1<<32-1)
		mtu, mok := integer(obj(p["identity"])["mtu"], 1<<32-1)
		if !present || found || !ok || !mok || row.Index != index || row.MTU != mtu || row.Received != 0 || row.Sent != 0 {
			return false
		}
		found = true
	}
	return found == present
}
func (s *suite) recreationViews(a, b *client, dir string, v object) bool {
	raw, e := s.faultCounterPage(a, generation(v))
	return e == nil && historyCounterSource(v, raw) && s.faultCompare(a, b, dir, v)
}
func (s *suite) recreationAppendedViews(a, b *client, dir string, before, after object, mode string) bool {
	if !recreationAppend(before, after, mode) {
		return false
	}
	old, _ := history(before, recreationName, generation(before))
	points, _ := history(after, recreationName, generation(after))
	for i := len(old); i < len(points); i++ {
		v, e := api(a, s.ctx, historyPath(recreationName, text(points[i]["generation"])), 200)
		if e != nil || !reflect.DeepEqual(obj(v["history"])["samples"], obj(after["history"])["samples"].([]any)[:i+1]) || !s.recreationViews(a, b, dir, v) {
			return false
		}
	}
	return s.recreationViews(a, b, dir, before)
}
func (s *suite) recreationNative(a *client, old string, resume func() bool) (object, error) {
	return s.faultNativeCollection(a, func() (object, error) {
		var selected object
		var e error
		if resume == nil {
			selected, e = s.nextNativeObservation(a, old)
		} else {
			if !resume() {
				return nil, errContract
			}
			_, e = s.nextObservation(a, old)
			if e == nil {
				selected, e = api(a, s.ctx, "/api/v1/observations/current?"+url.Values{"generation": {nextHistoryGeneration(old)}}.Encode(), 200)
			}
		}
		if e != nil || !summary(selected) || obj(selected["counters"])["latest_status"] != "ready" || obj(selected["interfaces"])["latest_status"] != "ready" {
			return nil, errContract
		}
		v, e := api(a, s.ctx, historyPath(recreationName, generation(selected)), 200)
		if e != nil || !sameFaultSection(v["counters"], selected["counters"]) || !sameFaultSection(v["interfaces"], selected["interfaces"]) {
			return nil, errContract
		}
		return v, nil
	})
}
func (s *suite) recreationTransition(a *client, core *service, old, action string, present bool) (object, error) {
	stage := s.stage
	s.stage = stage + "/idle-predecessor"
	idle, e := api(a, s.ctx, "/api/v1/observations/current", 200)
	if e != nil || !summary(idle) || generation(idle) != old || obj(idle["observation"])["collecting"] != false {
		return nil, errContract
	}
	s.stage = stage + "/owned-short-suspension"
	resume, e := s.pauseOwnedHistoryCore(core, 0)
	if e != nil {
		return nil, e
	}
	defer resume()
	s.stage = stage + "/fixed-owned-interface-transition"
	if action != "create" && action != "destroy" {
		return nil, errContract
	}
	out, ok := command(s.ctx, recreationFixture, action)
	if !ok || len(out) != 0 || !s.historyProcessState(core, true) || !s.historyNoChildren(core) {
		return nil, errContract
	}
	s.stage = stage
	v, e := s.recreationNative(a, old, resume)
	if e != nil || !s.historyProcessState(core, false) {
		return nil, errContract
	}
	data, ok := commandAs(s.ctx, pfUser, "/home/arxwall-conformance/counter-oracle")
	rows, valid := counterOracle(data)
	if !ok || !valid || !recreationKernel(v, rows, present) {
		return nil, errContract
	}
	return v, nil
}
func (s *suite) recreationCurrent(a, b *client, dir string, before object, mode string) (object, error) {
	idle, e := api(a, s.ctx, "/api/v1/observations/current", 200)
	if e != nil || !summary(idle) || obj(idle["observation"])["collecting"] != false {
		return nil, errContract
	}
	v, e := api(a, s.ctx, historyPath(recreationName, generation(idle)), 200)
	if e != nil || generation(v) != generation(before) && !s.recreationAppendedViews(a, b, dir, before, v, mode) {
		return nil, errContract
	}
	return v, nil
}
func (s *suite) faultRecreation(a, b *client, dir string, core *service) (ok bool) {
	defer func() {
		out, restored := command(s.ctx, recreationFixture, "cleanup")
		if !restored || len(out) != 0 {
			s.stage, ok = "history-native-recreation-fixture-restoration", false
		}
	}()
	s.stage = "history-native-created-interface-first-zero-baseline"
	idle, e := api(a, s.ctx, "/api/v1/observations/current", 200)
	if e != nil || !summary(idle) || obj(idle["observation"])["collecting"] != false {
		return false
	}
	preID := generation(idle)
	absent, e := api(a, s.ctx, historyPath(recreationName, preID), 404)
	if e != nil || !apiFailure(absent, "interface_not_observed") {
		return false
	}
	first, e := s.recreationTransition(a, core, preID, "create", true)
	if e != nil || !recreationFirst(first, preID) || !s.recreationViews(a, b, dir, first) {
		return false
	}
	continuous, e := s.recreationNative(a, generation(first), nil)
	if e != nil || !s.recreationAppendedViews(a, b, dir, first, continuous, "continuous") {
		return false
	}
	s.pass(s.stage)
	s.stage = "history-native-disappearance-exact-first-missing-gap"
	previous, e := s.recreationCurrent(a, b, dir, continuous, "continuous")
	if e != nil {
		return false
	}
	missing, e := s.recreationTransition(a, core, generation(previous), "destroy", false)
	if e != nil || generation(missing) != nextHistoryGeneration(generation(previous)) || !s.recreationAppendedViews(a, b, dir, previous, missing, "disappearance") || !s.recreationViews(a, b, dir, first) {
		return false
	}
	s.pass(s.stage)
	s.stage = "history-native-repeated-absence-null-facts-and-pinned-views"
	repeated, e := s.recreationNative(a, generation(missing), nil)
	if e != nil || !s.recreationAppendedViews(a, b, dir, missing, repeated, "missing") {
		return false
	}
	absent, e = api(a, s.ctx, historyPath(recreationName, preID), 404)
	if e != nil || !apiFailure(absent, "interface_not_observed") {
		return false
	}
	s.pass(s.stage)
	s.stage = "history-native-recreation-baseline-and-continuous-zero-without-gap-bridge"
	stage := s.stage
	s.stage = stage + "/missing-predecessor"
	previous, e = s.recreationCurrent(a, b, dir, repeated, "missing")
	if e != nil {
		return false
	}
	s.stage = stage + "/recreate"
	recreated, e := s.recreationTransition(a, core, generation(previous), "create", true)
	if e != nil {
		return false
	}
	s.stage = stage + "/baseline-views"
	if !s.recreationAppendedViews(a, b, dir, previous, recreated, "baseline") {
		return false
	}
	s.stage = stage + "/resume"
	resumed, e := s.recreationNative(a, generation(recreated), nil)
	if e != nil {
		return false
	}
	s.stage = stage + "/continuous-views"
	if !s.recreationAppendedViews(a, b, dir, recreated, resumed, "continuous") {
		return false
	}
	s.stage = stage + "/first-pin"
	if !s.recreationViews(a, b, dir, first) {
		return false
	}
	s.stage = stage + "/missing-pin"
	if !s.recreationViews(a, b, dir, missing) {
		return false
	}
	s.stage = stage + "/repeated-pin"
	if !s.recreationViews(a, b, dir, repeated) {
		return false
	}
	s.stage = stage
	s.pass(s.stage)
	return true
}
