// SPDX-License-Identifier: BSD-3-Clause
package backend

import (
	"encoding/base64"
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

type Metadata struct {
	Generation   string    `json:"generation"`
	Started      time.Time `json:"started"`
	Completed    time.Time `json:"completed"`
	AsOf         time.Time `json:"as_of"`
	Collecting   bool      `json:"collecting"`
	Stopped      bool      `json:"stopped"`
	RoutingTable uint32    `json:"routing_table"`
}
type Section struct {
	State            string     `json:"state"`
	Latest           string     `json:"latest_status"`
	AttemptStarted   time.Time  `json:"attempt_started"`
	AttemptCompleted time.Time  `json:"attempt_completed"`
	FactsStarted     *time.Time `json:"facts_started"`
	FactsCompleted   *time.Time `json:"facts_completed"`
	Count            *int       `json:"count"`
}
type OSFacts struct {
	Name         string `json:"name"`
	Release      string `json:"release"`
	Architecture string `json:"architecture"`
}
type OSSection struct {
	Section
	Facts *OSFacts `json:"facts"`
}
type PFFacts struct {
	Enabled    *bool  `json:"enabled"`
	StateCount string `json:"state_count"`
}
type PFSection struct {
	Section
	Facts *PFFacts `json:"facts"`
}
type Address struct {
	IP           string `json:"ip"`
	PrefixLength uint8  `json:"prefix_length"`
}
type Interface struct {
	Name          string    `json:"name"`
	Index         uint32    `json:"index"`
	Flags         uint32    `json:"flags"`
	MTU           *uint32   `json:"mtu"`
	RoutingDomain uint32    `json:"routing_domain"`
	Addresses     []Address `json:"addresses"`
}
type Counter struct {
	Name     string `json:"name"`
	MTU      uint32 `json:"mtu"`
	Received string `json:"received_bytes"`
	Sent     string `json:"sent_bytes"`
}
type Route struct {
	Family          uint8   `json:"family"`
	Destination     string  `json:"destination"`
	DestinationZone string  `json:"destination_zone"`
	Gateway         string  `json:"gateway"`
	Flags           string  `json:"flags"`
	References      string  `json:"references"`
	Uses            string  `json:"uses"`
	MTU             *uint32 `json:"mtu"`
	Locked          *bool   `json:"mtu_locked"`
	Priority        uint8   `json:"priority"`
	Interface       string  `json:"interface"`
}
type Page struct {
	Offset int             `json:"offset"`
	Limit  int             `json:"limit"`
	Total  *int            `json:"total"`
	Items  json.RawMessage `json:"items"`
	Next   *string         `json:"next_cursor"`
}
type Document struct {
	Checks      []ServiceCheck  `json:"checks"`
	Services    json.RawMessage `json:"items"`
	ServiceRows []Service       `json:"-"`
	History     *History        `json:"history"`
	Version     int             `json:"version"`
	Observation *Metadata       `json:"observation"`
	OS          *OSSection      `json:"os"`
	PF          *PFSection      `json:"pf"`
	PFRules     *RuleSection    `json:"pf_rules"`
	Scope       *string         `json:"scope"`
	Scanned     *uint32         `json:"scanned"`
	Interfaces  *Section        `json:"interfaces"`
	Counters    *Section        `json:"counters"`
	IPv4Routes  *Section        `json:"ipv4_routes"`
	IPv6Routes  *Section        `json:"ipv6_routes"`
	Section     *Section        `json:"section"`
	IPv4        *Section        `json:"ipv4"`
	IPv6        *Section        `json:"ipv6"`
	Complete    bool            `json:"complete"`
	Page        *Page           `json:"page"`
	Error       *struct {
		Code string `json:"code"`
	} `json:"error"`
	Result        string        `json:"result"`
	InterfaceRows []Interface   `json:"-"`
	CounterRows   []Counter     `json:"-"`
	RouteRows     []Route       `json:"-"`
	RuleRows      []RuleCounter `json:"-"`
}

func decimal(value string) bool {
	n, err := strconv.ParseUint(value, 10, 64)
	return err == nil && strconv.FormatUint(n, 10) == value
}
func validSection(s *Section) bool {
	if s == nil || len(s.State) == 0 || len(s.State) > 64 || len(s.Latest) == 0 || len(s.Latest) > 64 {
		return false
	}
	if s.Count != nil && (*s.Count < 0 || *s.Count > 8192) {
		return false
	}
	switch s.State {
	case "missing":
		return s.FactsStarted == nil && s.FactsCompleted == nil && s.Count == nil
	case "ready", "stale":
		return s.FactsStarted != nil && s.FactsCompleted != nil && s.Count != nil
	default:
		return true // Unknown additive status is displayed, never treated as ready.
	}
}
func cursorMatches(cursor, resource, generation string) bool {
	bytes, err := base64.RawURLEncoding.Strict().DecodeString(cursor)
	if err != nil || base64.RawURLEncoding.EncodeToString(bytes) != cursor {
		return false
	}
	parts := strings.Split(string(bytes), "~")
	return len(parts) == 4 && parts[0] == "/"+resource && parts[1] == generation
}
func validPF(s *PFSection) bool {
	if s == nil || !validSection(&s.Section) {
		return false
	}
	if s.Facts == nil {
		return s.State != "ready" && s.State != "stale" && s.Count == nil && s.FactsStarted == nil && s.FactsCompleted == nil
	}
	return s.State != "missing" && s.Count != nil && *s.Count == 1 && s.FactsStarted != nil && s.FactsCompleted != nil && s.Facts.Enabled != nil && decimal(s.Facts.StateCount)
}
func validDocument(d Document, resource string) bool {
	if d.Observation == nil || !Generation(d.Observation.Generation) {
		return false
	}
	if resource == "services" {
		return validServices(d)
	}
	if resource == "service-checks" {
		return validServiceChecks(d)
	}
	if resource == "history" {
		return validHistory(d)
	}
	if resource == "current" {
		if d.PFRules != nil && !validRuleSection(d.PFRules) {
			return false
		}
		if d.PF != nil && !validPF(d.PF) {
			return false
		}
		if d.OS == nil || !validSection(&d.OS.Section) || !validSection(d.Interfaces) || !validSection(d.Counters) || !validSection(d.IPv4Routes) || !validSection(d.IPv6Routes) {
			return false
		}
		if d.OS.State == "missing" && d.OS.Facts != nil || (d.OS.State == "ready" || d.OS.State == "stale") && d.OS.Facts == nil {
			return false
		}
		return d.OS.Facts == nil || len(d.OS.Facts.Name) <= 256 && len(d.OS.Facts.Release) <= 256 && len(d.OS.Facts.Architecture) <= 256
	}
	if resource == "pf" {
		return validPF(d.PF) && d.Page == nil
	}
	if resource == "pf-rules" {
		return validRules(d)
	}
	if resource == "routes" {
		if !validSection(d.IPv4) || !validSection(d.IPv6) {
			return false
		}
	} else if !validSection(d.Section) {
		return false
	}
	p := d.Page
	if p == nil || p.Offset < 0 || p.Offset > 8192 || p.Limit < 1 || p.Limit > 500 || p.Total != nil && (*p.Total < 0 || *p.Total > 8192) {
		return false
	}
	if p.Next != nil && (len(*p.Next) > 216 || !cursorMatches(*p.Next, resource, d.Observation.Generation)) {
		return false
	}
	if p.Total == nil {
		return string(p.Items) == "null" && p.Next == nil
	}
	if len(p.Items) == 0 || string(p.Items) == "null" {
		return false
	}
	var count int
	switch resource {
	case "interfaces":
		var rows []Interface
		if json.Unmarshal(p.Items, &rows) != nil {
			return false
		}
		count = len(rows)
		for _, row := range rows {
			if len(row.Name) > 256 || len(row.Addresses) > 1024 {
				return false
			}
			for _, a := range row.Addresses {
				if len(a.IP) > 256 || a.PrefixLength > 128 {
					return false
				}
			}
		}
	case "counters":
		var rows []Counter
		if json.Unmarshal(p.Items, &rows) != nil {
			return false
		}
		count = len(rows)
		for _, row := range rows {
			if len(row.Name) > 256 || !decimal(row.Received) || !decimal(row.Sent) {
				return false
			}
		}
	case "routes":
		var rows []Route
		if json.Unmarshal(p.Items, &rows) != nil {
			return false
		}
		count = len(rows)
		for _, row := range rows {
			if row.Family != 4 && row.Family != 6 || !decimal(row.References) || !decimal(row.Uses) || len(row.Destination) > 256 || len(row.DestinationZone) > 256 || len(row.Gateway) > 256 || len(row.Flags) > 256 || len(row.Interface) > 256 {
				return false
			}
		}
	}
	return count <= p.Limit && p.Offset+count <= *p.Total
}

func (d *Document) DecodeRows(resource string) {
	if resource == "services" {
		_ = json.Unmarshal(d.Services, &d.ServiceRows)
		return
	}
	if d.Page == nil {
		return
	}
	switch resource {
	case "interfaces":
		_ = json.Unmarshal(d.Page.Items, &d.InterfaceRows)
	case "counters":
		_ = json.Unmarshal(d.Page.Items, &d.CounterRows)
	case "routes":
		_ = json.Unmarshal(d.Page.Items, &d.RouteRows)
	case "pf-rules":
		_ = json.Unmarshal(d.Page.Items, &d.RuleRows)
	}
}
