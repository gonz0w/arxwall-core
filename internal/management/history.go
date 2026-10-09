// SPDX-License-Identifier: BSD-3-Clause
package management

import (
	"errors"
	"net/http"
	"net/url"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gonz0w/arxwall-core/internal/inventory"
	"github.com/gonz0w/arxwall-core/internal/observation"
)

type historySelection struct {
	id   observation.ID
	name string
}

func selectHistory(raw string) (historySelection, error) {
	var s historySelection
	if len(raw) > 512 {
		return s, errQuery
	}
	q, err := url.ParseQuery(raw)
	if err != nil {
		return s, errQuery
	}
	for key, values := range q {
		if len(values) != 1 || (key != "interface" && key != "generation") {
			return s, errQuery
		}
	}
	s.name = q.Get("interface")
	if len(s.name) == 0 || len(s.name) > 256 || !utf8.ValidString(s.name) {
		return s, errQuery
	}
	for _, r := range s.name {
		if unicode.IsControl(r) {
			return s, errQuery
		}
	}
	if v, ok := q["generation"]; ok {
		s.id, err = parseGeneration(v[0])
		if err != nil {
			return historySelection{}, errQuery
		}
	}
	return s, nil
}

type historyTotals struct {
	Received uint64 `json:"received_bytes,string"`
	Sent     uint64 `json:"sent_bytes,string"`
}
type historyIdentity struct {
	Index         uint32 `json:"index"`
	MTU           uint32 `json:"mtu"`
	RoutingDomain uint32 `json:"routing_domain"`
	Flags         uint32 `json:"flags"`
}
type historyDelta struct {
	Received  uint64 `json:"received_bytes,string"`
	Sent      uint64 `json:"sent_bytes,string"`
	ElapsedNS uint64 `json:"elapsed_ns,string"`
}
type historySample struct {
	Generation         string                        `json:"generation"`
	CounterStatus      inventory.Status              `json:"counter_status"`
	CounterStarted     time.Time                     `json:"counter_started"`
	CounterCompleted   time.Time                     `json:"counter_completed"`
	InterfaceStatus    inventory.Status              `json:"interface_status"`
	InterfaceStarted   time.Time                     `json:"interface_started"`
	InterfaceCompleted time.Time                     `json:"interface_completed"`
	Continuity         observation.TrafficContinuity `json:"continuity"`
	Totals             *historyTotals                `json:"totals"`
	Identity           *historyIdentity              `json:"identity"`
	Delta              *historyDelta                 `json:"delta"`
}
type historySeries struct {
	Interface     string          `json:"interface"`
	MaxSamples    int             `json:"max_samples"`
	WindowSeconds int             `json:"window_seconds"`
	Samples       []historySample `json:"samples"`
}
type historyResponse struct {
	Version     int           `json:"version"`
	Observation metadata      `json:"observation"`
	Interfaces  section       `json:"interfaces"`
	Counters    section       `json:"counters"`
	History     historySeries `json:"history"`
}

func historyOf(h observation.TrafficHistory) historyResponse {
	v := h.Observation
	r := historyResponse{Version: 1, Observation: meta(v), Interfaces: sectionOf(v.Interfaces, count(v.Interfaces.Facts)), Counters: sectionOf(v.Counters, count(v.Counters.Facts)),
		History: historySeries{Interface: h.Interface, MaxSamples: observation.TrafficCapacity, WindowSeconds: int(observation.TrafficWindow / time.Second), Samples: make([]historySample, 0, len(h.Samples))}}
	for _, p := range h.Samples {
		s := historySample{Generation: generation(p.Generation), CounterStatus: p.CounterStatus, CounterStarted: p.CounterStarted.UTC(), CounterCompleted: p.CounterCompleted.UTC(),
			InterfaceStatus: p.InterfaceStatus, InterfaceStarted: p.InterfaceStarted.UTC(), InterfaceCompleted: p.InterfaceCompleted.UTC(), Continuity: p.Continuity}
		if p.Totals != nil {
			s.Totals = &historyTotals{p.Totals.Received, p.Totals.Sent}
		}
		if p.Identity != nil {
			s.Identity = &historyIdentity{p.Identity.Index, p.Identity.MTU, p.Identity.RoutingDomain, p.Identity.Flags}
		}
		if p.Delta != nil {
			s.Delta = &historyDelta{p.Delta.Received, p.Delta.Sent, p.Delta.ElapsedNS}
		}
		r.History.Samples = append(r.History.Samples, s)
	}
	return r
}

func (h *handler) history(w http.ResponseWriter, raw string) {
	sel, err := selectHistory(raw)
	if err != nil {
		deny(w, 400, "invalid_query", "Query refused.")
		return
	}
	value, err := h.source.Traffic(sel.id, sel.name)
	switch {
	case errors.Is(err, observation.ErrPending):
		deny(w, 503, "observation_pending", "First observation is pending.")
	case errors.Is(err, observation.ErrExpired):
		deny(w, 410, "generation_expired", "Observation generation expired.")
	case errors.Is(err, observation.ErrInterfaceNotObserved):
		deny(w, 404, "interface_not_observed", "Interface not observed in the history window.")
	case err != nil:
		deny(w, 503, "observation_unavailable", "Observation unavailable.")
	default:
		send(w, 200, historyOf(value))
	}
}
