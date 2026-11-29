// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import "reflect"

func counterRecoveryStatus(status string) bool {
	return status == "permission-denied" || status == "limit-exceeded" || status == "native-error" || status == "timeout"
}

func counterRecoveryBaseline(before, after object, status string) bool {
	old, oe := history(before, "lo0", generation(before))
	points, pe := history(after, "lo0", generation(after))
	if oe != nil || pe != nil || !counterRecoveryStatus(status) || !failedHistoryPoint(before, status) || generation(after) != nextHistoryGeneration(generation(before)) || len(points) != len(old)+1 || !reflect.DeepEqual(old, points[:len(old)]) {
		return false
	}
	p := points[len(points)-1]
	return p["generation"] == generation(after) && p["counter_status"] == "ready" && p["interface_status"] == "ready" && p["continuity"] == "baseline" && p["delta"] == nil && bytesPair(p["totals"]) && identity(p["identity"])
}

// Restore only the fixed copied counter seam while the explicitly owned Core
// is stopped. Ordinary fresh-read callbacks can otherwise drain and skip the
// first periodic recovery baseline before requesting another publication.
func (s *suite) counterRecovery(a *client, core *service, status string) (object, error) {
	stage := s.stage
	s.stage = stage + "/recovery-idle-predecessor"
	idle, e := api(a, s.ctx, "/api/v1/observations/current", 200)
	if e != nil || !summary(idle) || obj(idle["observation"])["collecting"] != false {
		return nil, errContract
	}
	before, e := api(a, s.ctx, historyPath("lo0", generation(idle)), 200)
	if e != nil || !counterRecoveryStatus(status) || !failedHistoryPoint(before, status) {
		return nil, errContract
	}
	s.stage = stage + "/recovery-owned-suspension"
	resume, e := s.pauseOwnedHistoryCore(core, 0)
	if e != nil {
		return nil, e
	}
	defer resume()
	s.stage = stage
	recovered, e := s.faultNativeResume(a, generation(before), func() bool {
		return restoreHistoryCounters() && resume()
	})
	if e != nil {
		return nil, e
	}
	s.stage = stage + "/exact-first-recovery-baseline"
	if !s.historyProcessState(core, false) || !counterRecoveryBaseline(before, recovered, status) {
		return nil, errContract
	}
	s.stage = stage
	return recovered, nil
}
