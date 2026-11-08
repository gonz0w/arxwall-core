// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"strings"
	"time"
)

// Native scheduling has a small allowance over the public three-second command
// budget. A timeout relabel, valid prefix or unbounded attempt cannot qualify.
func boundedCounterCommandFailure(v object, status string) bool {
	if status != "limit-exceeded" && status != "native-error" || !failedHistoryPoint(v, status) {
		return false
	}
	sec := obj(v["counters"])
	elapsed := timeValue(sec["attempt_completed"]).Sub(timeValue(sec["attempt_started"]))
	return elapsed >= 0 && elapsed <= 6*time.Second
}

// Observe completion through the public envelope, then stop only the explicitly
// owned Core to verify its direct children have been reaped. No HTTP calls occur
// while it is stopped. A racing new collection fails this gate rather than
// guessing cleanup from a response or signaling an unowned process.
func (s *suite) faultChildCleanup(a *client, core *service, selected string) bool {
	stage := s.stage
	s.stage = stage + "/bounded-owned-child-cleanup"
	until := time.Now().Add(6 * time.Second)
	for time.Now().Before(until) {
		v, e := api(a, s.ctx, "/api/v1/observations/current", 200)
		if e != nil || !summary(v) || !validGeneration(selected) || !validGeneration(generation(v)) || strings.Split(generation(v), ".")[0] != strings.Split(selected, ".")[0] || sequence(generation(v)) < sequence(selected) {
			return false
		}
		if obj(v["observation"])["collecting"] == false {
			resume, e := s.pauseOwnedHistoryCore(core, 0)
			if resume != nil {
				defer resume()
			}
			if e != nil || !s.historyNoChildren(core) || !resume() || !s.historyProcessState(core, false) {
				return false
			}
			s.stage = stage
			return true
		}
		if waitHistoryPause(s.ctx, 20*time.Millisecond) != nil {
			return false
		}
	}
	return false
}
