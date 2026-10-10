// SPDX-License-Identifier: BSD-3-Clause
package management

import (
	"net/http"

	"github.com/gonz0w/arxwall-core/internal/observation"
	"github.com/gonz0w/arxwall-core/internal/platform/openbsd"
)

type rulesSection struct {
	section
	Scope   *string `json:"scope"`
	Scanned *uint32 `json:"scanned"`
}
type ruleCounter struct {
	Number         uint32 `json:"number"`
	Label          string `json:"label"`
	Evaluations    uint64 `json:"evaluations,string"`
	PacketsIn      uint64 `json:"packets_in,string"`
	BytesIn        uint64 `json:"bytes_in,string"`
	PacketsOut     uint64 `json:"packets_out,string"`
	BytesOut       uint64 `json:"bytes_out,string"`
	StateCreations uint64 `json:"state_creations,string"`
}

func rulesOf(v observation.Section[openbsd.PFRules]) rulesSection {
	n := 0
	if v.Facts != nil {
		n = len(v.Facts.Counters)
	}
	s := rulesSection{section: sectionOf(v, n)}
	if v.Facts != nil {
		scope, scanned := v.Facts.Scope, v.Facts.Scanned
		s.Scope, s.Scanned = &scope, &scanned
	}
	return s
}
func (h *handler) rulePage(w http.ResponseWriter, v observation.View, sel selection, resource string) {
	values := []ruleCounter{}
	if v.PFRules.Facts != nil {
		for _, r := range v.PFRules.Facts.Counters {
			values = append(values, ruleCounter{r.Number, r.Label, r.Evaluations, r.PacketsIn, r.BytesIn, r.PacketsOut, r.BytesOut, r.StateCreations})
		}
	}
	p, err := makePage(values, v.PFRules.Facts != nil, sel, v.ID, resource)
	if err != nil {
		deny(w, 400, "invalid_query", "Page boundary refused.")
		return
	}
	s := rulesOf(v.PFRules)
	send(w, 200, struct {
		Version     int               `json:"version"`
		Observation metadata          `json:"observation"`
		Section     section           `json:"section"`
		Scope       *string           `json:"scope"`
		Scanned     *uint32           `json:"scanned"`
		Page        page[ruleCounter] `json:"page"`
	}{1, meta(v), s.section, s.Scope, s.Scanned, p})
}
