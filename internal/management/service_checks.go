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

func readinessOf(v observation.View) serviceChecksResponse {
	checks := []namedCheck{
		{"dhcpd.udp67-bound", "dhcpd", "unknown"},
		{"dhcpleased.control-bound", "dhcpleased", "unknown"},
		{"iked.control-bound", "iked", "unknown"},
		{"nsd.tcp53-listening", "nsd", "unknown"},
		{"rad.control-bound", "rad", "unknown"},
		{"relayd.control-bound", "relayd", "unknown"},
		{"slaacd.control-bound", "slaacd", "unknown"},
		{"sshd.tcp22-listening", "sshd", "unknown"},
		{"syslogd.log-bound", "syslogd", "unknown"},
		{"unbound.tcp53-listening", "unbound", "unknown"},
		{"unwind.control-bound", "unwind", "unknown"},
	}
	if f := v.Endpoints.Facts; f != nil {
		for i, b := range f {
			switch b {
			case '1':
				checks[i].Result = "satisfied"
			case '0':
				checks[i].Result = "unsatisfied"
			}
		}
	}
	return serviceChecksResponse{1, meta(v), sectionOf(v.Endpoints, len(checks)), "local-kernel-endpoint", checks}
}
