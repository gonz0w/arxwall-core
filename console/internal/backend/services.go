// SPDX-License-Identifier: BSD-3-Clause
package backend

import (
	"encoding/json"
	"net/url"
)

// Accounting names establish neither executable identity nor functional health.
type Service struct {
	Name     string  `json:"name"`
	Presence string  `json:"presence"`
	Observed *uint32 `json:"observed_processes"`
	Stopped  *uint32 `json:"stopped_processes"`
	Zombie   *uint32 `json:"zombie_processes"`
	Enabled  string  `json:"enabled"`
	Health   string  `json:"health"`
}

func ServicesQuery(raw string) (url.Values, error) {
	q, err := Query(raw, false)
	if err != nil || raw != "" && raw != "generation="+q.Get("generation") {
		return nil, ErrQuery
	}
	return q, nil
}

func validServices(d Document) bool {
	s, m := d.Section, d.Observation
	if !validSection(s) || d.Page != nil || d.Scope == nil || *d.Scope != "host-process-names" || m == nil || m.Started.IsZero() || m.Completed.Before(m.Started) || m.AsOf.Before(m.Completed) || s.AttemptStarted.IsZero() || s.AttemptCompleted.Before(s.AttemptStarted) || s.AttemptCompleted.After(m.AsOf) {
		return false
	}
	if s.Count == nil {
		return s.FactsStarted == nil && s.FactsCompleted == nil && string(d.Services) == "null"
	}
	if *s.Count != 12 || s.FactsStarted == nil || s.FactsCompleted == nil || s.FactsStarted.IsZero() || s.FactsCompleted.Before(*s.FactsStarted) || s.FactsCompleted.After(m.AsOf) {
		return false
	}
	var rows []Service
	if json.Unmarshal(d.Services, &rows) != nil || len(rows) != 12 {
		return false
	}
	names := [...]string{"dhcpd", "dhcpleased", "iked", "nsd", "ntpd", "rad", "relayd", "slaacd", "sshd", "syslogd", "unbound", "unwind"}
	var total uint64
	for i, r := range rows {
		if r.Name != names[i] || r.Enabled != "unknown" || r.Health != "unknown" || r.Observed == nil || r.Stopped == nil || r.Zombie == nil || *r.Observed > 16384 || uint64(*r.Stopped)+uint64(*r.Zombie) > uint64(*r.Observed) {
			return false
		}
		presence := "not-observed"
		if *r.Observed > 0 {
			presence = "observed"
		}
		if r.Presence != presence {
			return false
		}
		total += uint64(*r.Observed)
	}
	return total <= 16384
}
