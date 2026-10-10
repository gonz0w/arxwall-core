// SPDX-License-Identifier: BSD-3-Clause

// Package pfruleworker owns a one-shot PF rule result boundary. It is private
// process output and a connected local read component, not the management API.
package pfruleworker

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode"
	"unicode/utf8"

	"github.com/gonz0w/arxwall-core/internal/platform/openbsd"
)

const MaxFrameBytes = 512 * 1024

var ErrFrame = errors.New("invalid PF rule worker frame")

type frame struct {
	Version int             `json:"version"`
	Rules   openbsd.PFRules `json:"rules"`
}

// Encode emits one canonical JSON document, without a newline or partial facts.
func Encode(rules openbsd.PFRules) ([]byte, error) {
	if !validRules(rules) {
		return nil, ErrFrame
	}
	data, err := json.Marshal(frame{Version: 1, Rules: rules})
	if err != nil || len(data) > MaxFrameBytes {
		return nil, ErrFrame
	}
	return data, nil
}

// Decode accepts only the canonical representation produced by this worker.
// Re-encoding rejects duplicate/missing/unknown fields, nulls, alternate number
// forms, invalid surrogate escapes, reordered fields and trailing documents.
// Successful process exit and EOF must be checked independently by the supervisor.
func Decode(data []byte) (openbsd.PFRules, error) {
	if len(data) == 0 || len(data) > MaxFrameBytes || !utf8.Valid(data) {
		return openbsd.PFRules{}, ErrFrame
	}
	var value struct {
		Version int `json:"version"`
		Rules   struct {
			Scope    string          `json:"scope"`
			Scanned  uint32          `json:"scanned"`
			Counters boundedCounters `json:"counters"`
		} `json:"rules"`
	}
	if json.Unmarshal(data, &value) != nil || value.Version != 1 {
		return openbsd.PFRules{}, ErrFrame
	}
	rules := openbsd.PFRules{Scope: value.Rules.Scope, Scanned: value.Rules.Scanned, Counters: value.Rules.Counters}
	canonical, err := Encode(rules)
	if err != nil || !bytes.Equal(data, canonical) {
		return openbsd.PFRules{}, ErrFrame
	}
	return rules, nil
}

func validRules(rules openbsd.PFRules) bool {
	if rules.Scope != "main-labelled-only" || rules.Scanned > openbsd.MaxPFScannedRules || rules.Counters == nil ||
		len(rules.Counters) > openbsd.MaxPFLabelledRules || uint32(len(rules.Counters)) > rules.Scanned {
		return false
	}
	for i, row := range rules.Counters {
		// Scanned counts returned native rows; rule numbers can have holes.
		if row.Number >= openbsd.MaxPFScannedRules || (i > 0 && row.Number <= rules.Counters[i-1].Number) ||
			row.Label == "" || len(row.Label) > openbsd.MaxPFLabelBytes || !utf8.ValidString(row.Label) {
			return false
		}
		for _, r := range row.Label {
			if unicode.IsControl(r) {
				return false
			}
		}
	}
	return true
}

// Stop while decoding, before an attacker can allocate an oversized row slice.
type boundedCounters []openbsd.PFRuleCounter

func (rows *boundedCounters) UnmarshalJSON(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	first, err := decoder.Token()
	if err != nil || first != json.Delim('[') {
		return ErrFrame
	}
	result := make(boundedCounters, 0)
	for decoder.More() {
		if len(result) == openbsd.MaxPFLabelledRules {
			return ErrFrame
		}
		var row openbsd.PFRuleCounter
		if decoder.Decode(&row) != nil {
			return ErrFrame
		}
		result = append(result, row)
	}
	last, err := decoder.Token()
	if err != nil || last != json.Delim(']') {
		return ErrFrame
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return ErrFrame
	}
	*rows = result
	return nil
}
