// SPDX-License-Identifier: BSD-3-Clause
package backend

import "time"

// ServiceCheck describes a single local report, never service-wide health.
type ServiceCheck struct {
	ID      string `json:"id"`
	Service string `json:"service"`
	Result  string `json:"result"`
}

func validServiceChecks(d Document) bool {
	s, m := d.Section, d.Observation
	if !validSection(s) || m == nil || m.Started.IsZero() || m.Completed.Before(m.Started) || d.Page != nil || d.Scope == nil || *d.Scope != "local-daemon-report" || len(d.Checks) != 1 || s.AttemptStarted.IsZero() || s.AttemptCompleted.Before(s.AttemptStarted) {
		return false
	}
	c := d.Checks[0]
	if c.ID != "ntpd.clock-synchronized" || c.Service != "ntpd" || len(c.Result) == 0 || len(c.Result) > 64 || m.AsOf.IsZero() {
		return false
	}
	if s.Count == nil {
		return s.State != "ready" && s.State != "stale" && s.Latest != "ready" && s.FactsStarted == nil && s.FactsCompleted == nil && c.Result == "unknown"
	}
	if s.State == "missing" || *s.Count != 1 || s.FactsStarted == nil || s.FactsCompleted == nil || s.FactsStarted.IsZero() || s.FactsCompleted.Before(*s.FactsStarted) || c.Result == "unknown" {
		return false
	}
	if s.Latest == "ready" && (!s.FactsStarted.Equal(s.AttemptStarted) || !s.FactsCompleted.Equal(s.AttemptCompleted)) {
		return false
	}
	// A clock moving backwards makes retained facts stale, not malformed.
	if s.State == "ready" && ((s.Latest != "ready" && knownCheckStatus(s.Latest)) || m.AsOf.Before(*s.FactsCompleted) || m.AsOf.Sub(*s.FactsCompleted) > 30*time.Second) {
		return false
	}
	return true
}

// ServiceCheckLabel keeps unknown future status/result values uncertain.
func ServiceCheckLabel(d Document) string {
	label := "Unknown"
	if d.Section == nil || len(d.Checks) != 1 {
		return label
	}
	s := d.Section
	knownStatus := knownCheckStatus(s.Latest)
	if knownStatus && (s.State == "stale" || s.State == "ready" && s.Latest == "ready") {
		switch d.Checks[0].Result {
		case "satisfied":
			label = "Reported synchronized"
		case "unsatisfied":
			label = "Reported unsynchronized"
		}
	}
	if s.State == "stale" {
		label = "Stale · " + label
	}
	return label
}

func knownCheckStatus(status string) bool {
	switch status {
	case "ready", "unsupported", "permission-denied", "timeout", "malformed-output", "limit-exceeded", "native-error", "canceled", "not-collected":
		return true
	}
	return false
}
