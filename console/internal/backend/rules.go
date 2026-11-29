// SPDX-License-Identifier: BSD-3-Clause
package backend

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// These independent DTOs consume the public contract, without Core imports.
type RuleSection struct {
	Section
	Scope   *string `json:"scope"`
	Scanned *uint32 `json:"scanned"`
}
type RuleCounter struct {
	Number         *uint32 `json:"number"`
	Label          string  `json:"label"`
	Evaluations    string  `json:"evaluations"`
	PacketsIn      string  `json:"packets_in"`
	BytesIn        string  `json:"bytes_in"`
	PacketsOut     string  `json:"packets_out"`
	BytesOut       string  `json:"bytes_out"`
	StateCreations string  `json:"state_creations"`
}

func validRuleSection(s *RuleSection) bool {
	if s == nil || !validSection(&s.Section) {
		return false
	}
	if s.Count == nil {
		return s.State != "ready" && s.State != "stale" && s.Scope == nil && s.Scanned == nil && s.FactsStarted == nil && s.FactsCompleted == nil
	}
	return s.State != "missing" && *s.Count <= 512 && s.Scope != nil && *s.Scope == "main-labelled-only" && s.Scanned != nil && *s.Scanned <= 4096 && uint32(*s.Count) <= *s.Scanned && s.FactsStarted != nil && s.FactsCompleted != nil
}

func ruleCursor(value, generation string) (offset, limit int, ok bool) {
	data, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(value) > 216 || base64.RawURLEncoding.EncodeToString(data) != value {
		return 0, 0, false
	}
	parts := strings.Split(string(data), "~")
	if len(parts) != 4 || parts[0] != "/pf-rules" || parts[1] != generation || !Generation(generation) {
		return 0, 0, false
	}
	offset, e1 := strconv.Atoi(parts[2])
	limit, e2 := strconv.Atoi(parts[3])
	return offset, limit, e1 == nil && e2 == nil && offset > 0 && offset <= 512 && limit >= 1 && limit <= 500 && strconv.Itoa(offset) == parts[2] && strconv.Itoa(limit) == parts[3]
}

func validRules(d Document) bool {
	s, p := d.Section, d.Page
	if s == nil || !validRuleSection(&RuleSection{*s, d.Scope, d.Scanned}) || p == nil || p.Offset < 0 || p.Offset > 512 || p.Limit < 1 || p.Limit > 500 {
		return false
	}
	if s.Count == nil {
		return p.Total == nil && string(p.Items) == "null" && p.Next == nil && p.Offset == 0
	}
	if p.Total == nil || *p.Total != *s.Count || p.Offset > *p.Total || len(p.Items) == 0 || string(p.Items) == "null" {
		return false
	}
	var rows []RuleCounter
	if json.Unmarshal(p.Items, &rows) != nil || rows == nil {
		return false
	}
	remaining := *p.Total - p.Offset
	want := min(remaining, p.Limit)
	if len(rows) != want {
		return false
	}
	for i, r := range rows {
		if r.Number == nil || *r.Number >= 4096 || i > 0 && *r.Number <= *rows[i-1].Number || len(r.Label) == 0 || len(r.Label) > 63 || !utf8.ValidString(r.Label) {
			return false
		}
		for _, c := range r.Label {
			if unicode.IsControl(c) {
				return false
			}
		}
		for _, value := range []string{r.Evaluations, r.PacketsIn, r.BytesIn, r.PacketsOut, r.BytesOut, r.StateCreations} {
			if !decimal(value) {
				return false
			}
		}
	}
	if p.Offset+len(rows) == *p.Total {
		return p.Next == nil
	}
	if p.Next == nil {
		return false
	}
	offset, limit, ok := ruleCursor(*p.Next, d.Observation.Generation)
	return ok && offset == p.Offset+len(rows) && limit == p.Limit
}

func ruleSelectionMatches(q url.Values, d Document) bool {
	if cursor := q.Get("cursor"); cursor != "" {
		offset, limit, ok := ruleCursor(cursor, d.Observation.Generation)
		return ok && offset == d.Page.Offset && limit == d.Page.Limit
	}
	limit := 100
	if q.Get("limit") != "" {
		limit, _ = strconv.Atoi(q.Get("limit")) // Query was validated before the request.
	}
	return d.Page.Offset == 0 && d.Page.Limit == limit
}
