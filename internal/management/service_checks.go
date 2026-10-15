// SPDX-License-Identifier: BSD-3-Clause
package management

import "github.com/gonz0w/arxwall-core/internal/observation"

type namedCheck struct {
	ID      string `json:"id"`
	Service string `json:"service"`
	Result  string `json:"result"`
}
type serviceChecksResponse struct {
	Version     int          `json:"version"`
	Observation metadata     `json:"observation"`
	Section     section      `json:"section"`
	Scope       string       `json:"scope"`
	Checks      []namedCheck `json:"checks"`
}

func serviceChecksOf(v observation.View) serviceChecksResponse {
	result := "unknown"
	if v.ServiceChecks.Facts != nil {
		result = "unsatisfied"
		if v.ServiceChecks.Facts.Synchronized {
			result = "satisfied"
		}
	}
	return serviceChecksResponse{1, meta(v), sectionOf(v.ServiceChecks, 1), "local-daemon-report", []namedCheck{{"ntpd.clock-synchronized", "ntpd", result}}}
}
