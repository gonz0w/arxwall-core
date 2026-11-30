// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"net/url"
	"os"
	"reflect"
)

func counterIdentityAvailability(point object, mtu any) bool {
	if point["interface_status"] == "ready" {
		return identity(point["identity"]) && obj(point["identity"])["mtu"] == mtu
	}
	return knownStatus(text(point["interface_status"])) && point["identity"] == nil && point["delta"] == nil && point["continuity"] == "identity-unavailable"
}
func interfaceHistoryIdentity(v, point object, rows []object) bool {
	status := obj(v["interfaces"])["latest_status"]
	if point["interface_status"] != status || !knownStatus(text(status)) {
		return false
	}
	found := false
	for _, row := range rows {
		if row["name"] != obj(v["history"])["interface"] {
			continue
		}
		if found {
			return false
		}
		found = true
		if status == "ready" {
			clues := object{}
			for _, key := range []string{"index", "mtu", "routing_domain", "flags"} {
				clues[key] = row[key]
			}
			if !identity(point["identity"]) || !reflect.DeepEqual(obj(point["identity"]), clues) {
				return false
			}
		}
	}
	// This retained-inventory fixture knows lo0 from the prior native read.
	// Its stale clues remain inventory facts, never a new history identity.
	return !found && missingNativeHistoryPoint(point) || found && (status == "ready" || point["identity"] == nil) || len(rows) == 0 && missingIdentitySection(v["interfaces"]) && point["identity"] == nil
}
func identityUnavailablePoint(point object) bool {
	_, identityPresent := point["identity"]
	_, deltaPresent := point["delta"]
	return identityPresent && deltaPresent && point["counter_status"] == "ready" && point["interface_status"] == "permission-denied" && point["continuity"] == "identity-unavailable" && point["identity"] == nil && point["delta"] == nil && bytesPair(point["totals"])
}
func identityGapAppend(before, after object) bool {
	old, oe := history(before, "lo0", generation(before))
	points, pe := history(after, "lo0", generation(after))
	if oe != nil || pe != nil || len(points) <= len(old) || !reflect.DeepEqual(old, points[:len(old)]) || points[len(points)-1]["generation"] != generation(after) {
		return false
	}
	for i := len(old); i < len(points); i++ {
		if points[i]["generation"] != nextHistoryGeneration(text(points[i-1]["generation"])) || !identityUnavailablePoint(points[i]) {
			return false
		}
	}
	return true
}
func retainedInterfaceFailure(failed, ready object) bool {
	f, r := obj(failed["section"]), obj(ready["section"])
	left, ln, le := page(failed, "interfaces", generation(failed))
	right, rn, re := page(ready, "interfaces", generation(ready))
	return le == nil && re == nil && ln == "" && rn == "" && len(left) > 0 && reflect.DeepEqual(left, right) && section(f) && section(r) && r["latest_status"] == "ready" &&
		f["state"] == "stale" && f["latest_status"] == "permission-denied" && f["facts_started"] != nil && f["facts_completed"] != nil &&
		timeValue(f["attempt_started"]).After(timeValue(r["facts_completed"])) && f["attempt_started"] != r["attempt_started"] && f["facts_started"] == r["facts_started"] && f["facts_completed"] == r["facts_completed"] && f["count"] == r["count"]
}
func identityRecoveryBaseline(before, after object) bool {
	old, oe := history(before, "lo0", generation(before))
	points, pe := history(after, "lo0", generation(after))
	if oe != nil || pe != nil || len(points) != len(old)+1 || generation(after) != nextHistoryGeneration(generation(before)) || !reflect.DeepEqual(old, points[:len(old)]) || !identityUnavailablePoint(old[len(old)-1]) {
		return false
	}
	p := points[len(points)-1]
	return p["generation"] == generation(after) && p["counter_status"] == "ready" && p["interface_status"] == "ready" && p["continuity"] == "baseline" && identity(p["identity"]) && bytesPair(p["totals"]) && p["delta"] == nil
}
func (s *suite) identityInterfacePage(a *client, id string) (object, error) {
	v, e := api(a, s.ctx, "/api/v1/observations/current/interfaces?"+url.Values{"generation": {id}, "limit": {"500"}}.Encode(), 200)
	if e != nil {
		return nil, errContract
	}
	_, next, e := page(v, "interfaces", id)
	if e != nil || next != "" {
		return nil, errContract
	}
	return v, nil
}
func (s *suite) identitySelected(a *client, selected object, state string) (object, error) {
	if !summary(selected) || obj(selected["interfaces"])["state"] != state || obj(selected["interfaces"])["latest_status"] != "permission-denied" || obj(selected["counters"])["state"] != "ready" || obj(selected["counters"])["latest_status"] != "ready" {
		return nil, errContract
	}
	v, e := api(a, s.ctx, historyPath("lo0", generation(selected)), 200)
	if e != nil || !sameFaultSection(v["interfaces"], selected["interfaces"]) || !sameFaultSection(v["counters"], selected["counters"]) {
		return nil, errContract
	}
	points, e := history(v, "lo0", generation(selected))
	if e != nil {
		return nil, e
	}
	p := points[len(points)-1]
	if !identityUnavailablePoint(p) || p["interface_started"] != obj(v["interfaces"])["attempt_started"] || p["interface_completed"] != obj(v["interfaces"])["attempt_completed"] {
		return nil, errContract
	}
	return v, nil
}
func (s *suite) identityNativeState(a *client, old, state string) (object, error) {
	return s.faultNativeCollection(a, func() (object, error) {
		selected, e := s.nextNativeObservation(a, old)
		if e != nil {
			return nil, errContract
		}
		return s.identitySelected(a, selected, state)
	})
}
func (s *suite) identityNative(a *client, old string) (object, error) {
	return s.identityNativeState(a, old, "stale")
}
func (s *suite) identityAppendedViews(a, b *client, dir string, before, after, readyInterfaces object) bool {
	if !identityGapAppend(before, after) {
		return false
	}
	old, _ := history(before, "lo0", generation(before))
	points, _ := history(after, "lo0", generation(after))
	for _, p := range points[len(old):] {
		id := text(p["generation"])
		v, e := api(a, s.ctx, historyPath("lo0", id), 200)
		if e != nil {
			return false
		}
		raw, e := s.faultCounterPage(a, id)
		interfaces, ie := s.identityInterfacePage(a, id)
		if e != nil || ie != nil || !historyCounterSource(v, raw) || !retainedInterfaceFailure(interfaces, readyInterfaces) || !s.faultCompare(a, b, dir, v) {
			return false
		}
	}
	return true
}
func (s *suite) faultIdentity(a, b *client, dir string, core *service) (ok bool) {
	s.stage = "history-identity-denied-native-counters-retained-inventory-no-slope"
	current, e := api(a, s.ctx, "/api/v1/observations/current", 200)
	if e != nil {
		return false
	}
	before, e := s.faultNative(a, generation(current))
	if e != nil {
		return false
	}
	readyInterfaces, e := s.identityInterfacePage(a, generation(before))
	if e != nil {
		return false
	}
	seam := historyJail + "/sbin/ifconfig"
	defer func() {
		if os.Chmod(seam, 0555) != nil {
			s.stage, ok = "history-identity-fixture-restoration", false
		}
	}()
	if os.Chmod(seam, 0) != nil {
		return false
	}
	denied, e := s.identityNative(a, generation(before))
	if e != nil || !s.identityAppendedViews(a, b, dir, before, denied, readyInterfaces) || !s.faultCompare(a, b, dir, before) {
		return false
	}
	s.pass(s.stage)
	s.stage = "history-identity-repeated-denial-preserves-null-clues-and-pinned-views"
	repeated, e := s.identityNative(a, generation(denied))
	if e != nil || !s.identityAppendedViews(a, b, dir, denied, repeated, readyInterfaces) || !s.faultCompare(a, b, dir, denied) {
		return false
	}
	s.pass(s.stage)
	s.stage = "history-identity-recovery-baseline-then-continuous-without-gap-bridge"
	stage := s.stage
	s.stage = stage + "/idle-predecessor"
	// Hold the observed idle, childless owned Core across the lower native
	// bracket and execute restoration. A periodic collection cannot race that
	// transition; exactly the next baseline remains mandatory after resumption.
	current, e = api(a, s.ctx, "/api/v1/observations/current", 200)
	if e != nil || !summary(current) || obj(current["observation"])["collecting"] != false {
		return false
	}
	previous, e := api(a, s.ctx, historyPath("lo0", generation(current)), 200)
	if e != nil || generation(previous) != generation(repeated) && !identityGapAppend(repeated, previous) {
		return false
	}
	s.stage = stage + "/owned-transition"
	resume, e := s.pauseOwnedHistoryCore(core, 0)
	if e != nil {
		return false
	}
	defer resume()
	s.stage = stage
	recovered, e := s.faultNativeResume(a, generation(previous), func() bool { return os.Chmod(seam, 0555) == nil && resume() })
	if e != nil {
		return false
	}
	s.stage = stage + "/exact-first-baseline"
	if !s.historyProcessState(core, false) || !identityRecoveryBaseline(previous, recovered) {
		return false
	}
	s.stage = stage
	// Compare any extra denied-source views only after the exact recovery point
	// has been selected; expensive CLI/Console reads cannot age its predecessor.
	if generation(previous) != generation(repeated) && !s.identityAppendedViews(a, b, dir, repeated, previous, readyInterfaces) || !s.faultCompare(a, b, dir, recovered) || !s.faultCompare(a, b, dir, previous) {
		return false
	}
	resumed, e := s.faultNative(a, generation(recovered))
	if e != nil {
		return false
	}
	points, e := history(resumed, "lo0", generation(resumed))
	s.stage = stage + "/continuous-source"
	if e != nil || len(points) < 2 || !continuousPair(points[len(points)-2], points[len(points)-1]) || !s.rawCounterOracle(a, points, "lo0") || !s.faultCompare(a, b, dir, resumed) || !s.faultCompare(a, b, dir, recovered) || !s.faultCompare(a, b, dir, repeated) {
		return false
	}
	recovery, _ := history(recovered, "lo0", generation(recovered))
	if len(points) <= len(recovery) || !reflect.DeepEqual(recovery, points[:len(recovery)]) {
		return false
	}
	for i := len(recovery); i < len(points); i++ {
		if !continuousPair(points[i-1], points[i]) || !s.rawCounterOracle(a, points[:i+1], "lo0") {
			return false
		}
	}
	s.stage = stage
	s.pass(s.stage)
	return true
}
