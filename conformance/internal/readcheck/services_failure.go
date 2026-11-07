// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"strings"
	"time"
)

const serviceFailureKind = "independent-service-command-failure-composition-not-full-m1-acceptance"

var serviceFailureCases = [...]struct{ mode, status string }{
	{"timeout", "timeout"},
	{"malformed", "malformed-output"},
	{"denied", "permission-denied"},
	{"stdout-limit", "limit-exceeded"},
	{"stderr-limit", "limit-exceeded"},
	{"failed-exit", "native-error"},
	{"truncated", "malformed-output"},
	{"record-limit", "limit-exceeded"},
	{"line-limit", "limit-exceeded"},
}

func serviceFixtureMode(mode string) bool {
	if mode == "native" {
		return true
	}
	for _, tc := range serviceFailureCases {
		if mode == tc.mode && mode != "denied" {
			return true
		}
	}
	return false
}

// Failure facts must come from a successful native predecessor in the same
// context. A partial prefix, relabelled limit, retimed fact or overlapping
// attempt cannot supply evidence. Six seconds is a test scheduling allowance,
// not a change to the product's three-second command deadline.
func serviceFailure(after, before object, status string) bool {
	return serviceFailureReason(after, before, status) == ""
}

// Fixed diagnostic categories carry no rows, IDs, timestamps or native details.
func serviceFailureReason(after, before object, status string) string {
	if status != "timeout" && status != "malformed-output" && status != "permission-denied" && status != "limit-exceeded" && status != "native-error" {
		return "invalid-failure-status"
	}
	_, aok := services(after, generation(after))
	_, bok := services(before, generation(before))
	a, b := obj(after["section"]), obj(before["section"])
	if !aok || !bok || !validGeneration(generation(after)) || !validGeneration(generation(before)) ||
		strings.Split(generation(after), ".")[0] != strings.Split(generation(before), ".")[0] ||
		sequence(generation(after)) <= sequence(generation(before)) {
		return "section-or-generation"
	}
	if b["latest_status"] != "ready" || b["state"] == "missing" ||
		a["latest_status"] != status || a["state"] != "stale" ||
		obj(after["observation"])["collecting"] != false {
		return "status-or-state"
	}
	if !retainedServices(after, before) || after["scope"] != before["scope"] {
		return "retained-facts"
	}
	if timeValue(a["attempt_started"]).Before(timeValue(b["attempt_completed"])) {
		return "attempt-order"
	}
	duration := serviceAttemptDuration(after)
	if duration < 0 || duration > 6*time.Second || status == "timeout" && duration < 2*time.Second {
		return "attempt-duration"
	}
	return ""
}
