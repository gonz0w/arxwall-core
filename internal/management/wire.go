// SPDX-License-Identifier: BSD-3-Clause
package management

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gonz0w/arxwall-core/internal/inventory"
	"github.com/gonz0w/arxwall-core/internal/observation"
)

type metadata struct {
	Generation   string    `json:"generation"`
	Started      time.Time `json:"started"`
	Completed    time.Time `json:"completed"`
	AsOf         time.Time `json:"as_of"`
	Collecting   bool      `json:"collecting"`
	Stopped      bool      `json:"stopped"`
	RoutingTable uint32    `json:"routing_table"`
}
type section struct {
	State            observation.State `json:"state"`
	LatestStatus     inventory.Status  `json:"latest_status"`
	AttemptStarted   time.Time         `json:"attempt_started"`
	AttemptCompleted time.Time         `json:"attempt_completed"`
	FactsStarted     *time.Time        `json:"facts_started"`
	FactsCompleted   *time.Time        `json:"facts_completed"`
	Count            *int              `json:"count"`
}
type osFacts struct {
	Name         string `json:"name"`
	Release      string `json:"release"`
	Architecture string `json:"architecture"`
}
type osSection struct {
	section
	Facts *osFacts `json:"facts"`
}
type pfFacts struct {
	Enabled    bool   `json:"enabled"`
	StateCount uint64 `json:"state_count,string"`
}
type pfSection struct {
	section
	Facts *pfFacts `json:"facts"`
}

func pfOf(v observation.Section[inventory.PFStatus]) pfSection {
	s := pfSection{section: sectionOf(v, 1)}
	if v.Facts != nil {
		s.Facts = &pfFacts{v.Facts.Enabled, v.Facts.StateCount}
	}
	return s
}

type summary struct {
	Version     int           `json:"version"`
	Observation metadata      `json:"observation"`
	OS          osSection     `json:"os"`
	Interfaces  section       `json:"interfaces"`
	Counters    section       `json:"counters"`
	IPv4Routes  section       `json:"ipv4_routes"`
	IPv6Routes  section       `json:"ipv6_routes"`
	PF          *pfSection    `json:"pf,omitempty"`
	PFRules     *rulesSection `json:"pf_rules,omitempty"`
}
type address struct {
	IP           string `json:"ip"`
	PrefixLength uint8  `json:"prefix_length"`
}
type iface struct {
	Name          string    `json:"name"`
	Index         uint32    `json:"index"`
	Flags         uint32    `json:"flags"`
	MTU           *uint32   `json:"mtu"`
	RoutingDomain uint32    `json:"routing_domain"`
	Addresses     []address `json:"addresses"`
}
type counter struct {
	Name     string `json:"name"`
	MTU      uint32 `json:"mtu"`
	Received uint64 `json:"received_bytes,string"`
	Sent     uint64 `json:"sent_bytes,string"`
}
type route struct {
	Family          uint8   `json:"family"`
	Destination     string  `json:"destination"`
	DestinationZone string  `json:"destination_zone"`
	Gateway         string  `json:"gateway"`
	Flags           string  `json:"flags"`
	References      uint64  `json:"references,string"`
	Uses            uint64  `json:"uses,string"`
	MTU             *uint32 `json:"mtu"`
	MTULocked       *bool   `json:"mtu_locked"`
	Priority        uint8   `json:"priority"`
	Interface       string  `json:"interface"`
}
type page[T any] struct {
	Offset     int     `json:"offset"`
	Limit      int     `json:"limit"`
	Total      *int    `json:"total"`
	Items      []T     `json:"items"`
	NextCursor *string `json:"next_cursor"`
}
type listResponse[T any] struct {
	Version     int      `json:"version"`
	Observation metadata `json:"observation"`
	Section     section  `json:"section"`
	Page        page[T]  `json:"page"`
}
type routesResponse struct {
	Version     int         `json:"version"`
	Observation metadata    `json:"observation"`
	IPv4        section     `json:"ipv4"`
	IPv6        section     `json:"ipv6"`
	Complete    bool        `json:"complete"`
	Page        page[route] `json:"page"`
}

func meta(v observation.View) metadata {
	return metadata{generation(v.ID), v.Started.UTC(), v.Completed.UTC(), v.AsOf.UTC(), v.Collecting, v.Stopped, v.RoutingTable}
}
func sectionOf[T any](s observation.Section[T], count int) section {
	v := section{State: s.State, LatestStatus: s.LatestStatus, AttemptStarted: s.AttemptStarted.UTC(), AttemptCompleted: s.AttemptCompleted.UTC()}
	if s.Facts != nil {
		start, end := s.FactsStarted.UTC(), s.FactsCompleted.UTC()
		v.FactsStarted, v.FactsCompleted, v.Count = &start, &end, &count
	}
	return v
}
func count[T any](facts *[]T) int {
	if facts == nil {
		return 0
	}
	return len(*facts)
}
func summarize(v observation.View, pfConfigured, rulesConfigured bool) summary {
	s := summary{Version: 1, Observation: meta(v), OS: osSection{section: sectionOf(v.OS, 1)},
		Interfaces: sectionOf(v.Interfaces, count(v.Interfaces.Facts)), Counters: sectionOf(v.Counters, count(v.Counters.Facts)),
		IPv4Routes: sectionOf(v.IPv4Routes, count(v.IPv4Routes.Facts)), IPv6Routes: sectionOf(v.IPv6Routes, count(v.IPv6Routes.Facts))}
	if pfConfigured {
		pf := pfOf(v.PF)
		s.PF = &pf
	}
	if rulesConfigured {
		rules := rulesOf(v.PFRules)
		s.PFRules = &rules
	}
	if f := v.OS.Facts; f != nil {
		s.OS.Facts = &osFacts{f.Name, f.Release, f.Architecture}
	}
	return s
}

var errQuery = errors.New("invalid management query")

func generation(id observation.ID) string {
	return hex.EncodeToString(id.Context[:]) + "." + strconv.FormatUint(id.Sequence, 10)
}
func parseGeneration(s string) (observation.ID, error) {
	var id observation.ID
	parts := strings.Split(s, ".")
	if len(parts) != 2 || len(parts[0]) != 32 || len(parts[1]) > 20 {
		return id, errQuery
	}
	bytes, err := hex.DecodeString(parts[0])
	if err != nil {
		return id, errQuery
	}
	copy(id.Context[:], bytes)
	id.Sequence, err = strconv.ParseUint(parts[1], 10, 64)
	if err != nil || id.Sequence == 0 || id.Context == ([16]byte{}) || generation(id) != s {
		return observation.ID{}, errQuery
	}
	return id, nil
}

type selection struct {
	id            observation.ID
	offset, limit int
}

func selectPage(raw, resource string, paged bool) (selection, error) {
	sel := selection{limit: 100}
	if len(raw) > 512 {
		return sel, errQuery
	}
	query, err := url.ParseQuery(raw)
	if err != nil {
		return sel, errQuery
	}
	for key, values := range query {
		if len(values) != 1 || (key != "generation" && (!paged || (key != "limit" && key != "cursor"))) {
			return sel, errQuery
		}
	}
	if _, ok := query["cursor"]; ok {
		if len(query) != 1 {
			return sel, errQuery
		}
		token := query.Get("cursor")
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(token)
		if err != nil || len(decoded) > 160 || base64.RawURLEncoding.EncodeToString(decoded) != token {
			return sel, errQuery
		}
		parts := strings.Split(string(decoded), "~")
		if len(parts) != 4 || parts[0] != resource {
			return sel, errQuery
		}
		sel.id, err = parseGeneration(parts[1])
		if err != nil {
			return sel, err
		}
		sel.offset, err = parseInteger(parts[2], 1, 8192)
		if err != nil {
			return sel, err
		}
		sel.limit, err = parseInteger(parts[3], 1, 500)
		if err != nil {
			return sel, err
		}
		return sel, nil
	}
	if value, ok := query["generation"]; ok {
		sel.id, err = parseGeneration(value[0])
		if err != nil {
			return sel, err
		}
	}
	if value, ok := query["limit"]; ok {
		sel.limit, err = parseInteger(value[0], 1, 500)
		if err != nil {
			return sel, err
		}
	}
	return sel, nil
}
func parseInteger(s string, min, max int) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < min || n > max || strconv.Itoa(n) != s {
		return 0, errQuery
	}
	return n, nil
}
func makePage[T any](values []T, present bool, sel selection, id observation.ID, resource string) (page[T], error) {
	p := page[T]{Offset: sel.offset, Limit: sel.limit}
	if !present {
		if sel.offset != 0 {
			return p, errQuery
		}
		return p, nil
	}
	total := len(values)
	p.Total = &total
	if sel.offset > total {
		return p, errQuery
	}
	end := min(total, sel.offset+sel.limit)
	p.Items = append([]T{}, values[sel.offset:end]...)
	if end < total {
		token := base64.RawURLEncoding.EncodeToString([]byte(resource + "~" + generation(id) + "~" + strconv.Itoa(end) + "~" + strconv.Itoa(sel.limit)))
		p.NextCursor = &token
	}
	return p, nil
}
