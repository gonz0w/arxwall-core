// SPDX-License-Identifier: BSD-3-Clause
package management

import "github.com/gonz0w/arxwall-core/internal/observation"

type service struct {
	Name              string `json:"name"`
	Presence          string `json:"presence"`
	ObservedProcesses uint32 `json:"observed_processes"`
	StoppedProcesses  uint32 `json:"stopped_processes"`
	ZombieProcesses   uint32 `json:"zombie_processes"`
	Enabled           string `json:"enabled"`
	Health            string `json:"health"`
}

type servicesResponse struct {
	Version     int       `json:"version"`
	Observation metadata  `json:"observation"`
	Section     section   `json:"section"`
	Scope       string    `json:"scope"`
	Items       []service `json:"items"`
}

func servicesOf(v observation.View) servicesResponse {
	s := servicesResponse{Version: 1, Observation: meta(v), Section: sectionOf(v.Services, count(v.Services.Facts)), Scope: "host-process-names"}
	if v.Services.Facts != nil {
		s.Items = make([]service, 0, len(*v.Services.Facts))
		for _, row := range *v.Services.Facts {
			presence := "not-observed"
			if row.ObservedProcesses != 0 {
				presence = "observed"
			}
			s.Items = append(s.Items, service{row.Name, presence, row.ObservedProcesses, row.StoppedProcesses, row.ZombieProcesses, "unknown", "unknown"})
		}
	}
	return s
}

// Services have no pagination or query aliases. The only nonempty form is one
// literal canonical generation; empty separators/encoded keys cannot bypass it.
func selectServices(raw string) (selection, error) {
	sel, err := selectPage(raw, "/services", false)
	if err != nil || raw != "" && raw != "generation="+generation(sel.id) {
		return selection{}, errQuery
	}
	return sel, nil
}
