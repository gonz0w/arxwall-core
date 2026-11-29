// SPDX-License-Identifier: BSD-3-Clause
package backend

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"unicode/utf8"
)

func ruleVectors(t *testing.T) map[string]json.RawMessage {
	t.Helper()
	data, err := os.ReadFile("../../testdata/pf-rules-v1-examples.json")
	var packet []struct {
		Name     string
		Response json.RawMessage
	}
	if err != nil || json.Unmarshal(data, &packet) != nil || len(packet) != 6 {
		t.Fatal("public rule vectors")
	}
	v := map[string]json.RawMessage{}
	for _, f := range packet {
		v[f.Name] = f.Response
	}
	return v
}

func TestPublishedRuleTransportAndSummary(t *testing.T) {
	for name, data := range ruleVectors(t) {
		t.Run(name, func(t *testing.T) {
			resource, query, status := "pf-rules", url.Values{"limit": {"1"}}, 200
			if name == "summary" {
				resource, query = "current", nil
			}
			if name == "unconfigured" {
				status = 501
			}
			var calls atomic.Int32
			c, _, _ := clientFixture(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				path := "/api/v1/observations/current"
				if resource != "current" {
					path += "/" + resource
				}
				if r.Method != "GET" || r.URL.Path != path || r.URL.RawQuery != query.Encode() || r.Header.Get("Origin") != "" {
					t.Error("fixed public rule transport")
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				_, _ = w.Write(data)
			})
			d, err := c.Read(context.Background(), resource, query)
			if status == 501 {
				var f Failure
				if !errors.As(err, &f) || f.Status != 501 || f.Code != "not_implemented" {
					t.Fatal("unconfigured lost")
				}
				return
			}
			if err != nil {
				t.Fatal("public rule response refused", err)
			}
			if name == "summary" {
				if d.PFRules == nil || *d.PFRules.Count != 2 || *d.PFRules.Scanned != 5 {
					t.Fatal("rule summary missing")
				}
				d.PFRules = nil
				if !validDocument(d, "current") {
					t.Fatal("old summary incompatible")
				}
				return
			}
			d.DecodeRows("pf-rules")
			if name == "missing" {
				if d.Scope != nil || d.Scanned != nil || d.Section.Count != nil || d.RuleRows != nil {
					t.Fatal("missing became zero")
				}
			} else if name == "empty" {
				if d.RuleRows == nil || len(d.RuleRows) != 0 || *d.Scanned != 0 {
					t.Fatal("empty became missing")
				}
			} else if len(d.RuleRows) != 1 || d.RuleRows[0].BytesIn != "18446744073709551615" || d.RuleRows[0].Label != "<label>" {
				t.Fatal("exact rule facts lost")
			}
			if calls.Load() != 1 {
				t.Fatal("automatic follow-up")
			}
		})
	}
}

func TestRuleMalformedFactsAndPages(t *testing.T) {
	seed := ruleVectors(t)["precision-page"]
	mutations := map[string]func(map[string]any){
		"scope":              func(v map[string]any) { v["scope"] = "all-rules" },
		"scope-absent":       func(v map[string]any) { delete(v, "scope") },
		"scan-null":          func(v map[string]any) { v["scanned"] = nil },
		"scan-too-many":      func(v map[string]any) { v["scanned"] = 4097 },
		"scan-too-few":       func(v map[string]any) { v["scanned"] = 1 },
		"count":              func(v map[string]any) { v["section"].(map[string]any)["count"] = 513 },
		"count-mismatch":     func(v map[string]any) { v["section"].(map[string]any)["count"] = 1 },
		"missing-with-facts": func(v map[string]any) { v["section"].(map[string]any)["state"] = "missing" },
		"fact-time":          func(v map[string]any) { v["section"].(map[string]any)["facts_completed"] = nil },
		"items-null":         func(v map[string]any) { v["page"].(map[string]any)["items"] = nil },
		"items-short":        func(v map[string]any) { v["page"].(map[string]any)["items"] = []any{} },
		"cursor-missing":     func(v map[string]any) { v["page"].(map[string]any)["next_cursor"] = nil },
		"cursor-resource": func(v map[string]any) {
			v["page"].(map[string]any)["next_cursor"] = base64.RawURLEncoding.EncodeToString([]byte("/interfaces~01000000000000000000000000000000.1~1~1"))
		},
		"cursor-boundary": func(v map[string]any) {
			v["page"].(map[string]any)["next_cursor"] = base64.RawURLEncoding.EncodeToString([]byte("/pf-rules~01000000000000000000000000000000.1~2~1"))
		},
		"number-absent": func(v map[string]any) { delete(ruleRow(v), "number") },
		"number-null":   func(v map[string]any) { ruleRow(v)["number"] = nil },
		"number-bound":  func(v map[string]any) { ruleRow(v)["number"] = 4096 },
		"label-empty":   func(v map[string]any) { ruleRow(v)["label"] = "" },
		"label-bytes":   func(v map[string]any) { ruleRow(v)["label"] = strings.Repeat("é", 32) },
		"label-control": func(v map[string]any) { ruleRow(v)["label"] = "bad\nlabel" },
	}
	for _, field := range []string{"evaluations", "packets_in", "bytes_in", "packets_out", "bytes_out", "state_creations"} {
		for _, bad := range []any{nil, 0, "", "00", "-1", "1.0", "18446744073709551616"} {
			mutations[field+"-"+fmtValue(bad)] = func(v map[string]any) { ruleRow(v)[field] = bad }
		}
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			var v map[string]any
			_ = json.Unmarshal(seed, &v)
			mutate(v)
			data, _ := json.Marshal(v)
			var d Document
			if json.Unmarshal(data, &d) == nil && validDocument(d, "pf-rules") {
				t.Fatal("malformed facts accepted")
			}
		})
	}
}

func fmtValue(v any) string { b, _ := json.Marshal(v); return string(b) }
func ruleRow(v map[string]any) map[string]any {
	return v["page"].(map[string]any)["items"].([]any)[0].(map[string]any)
}

func TestRuleSelectionOrderingAndAbsence(t *testing.T) {
	vectors := ruleVectors(t)
	var d Document
	_ = json.Unmarshal(vectors["precision-page"], &d)
	var rows []RuleCounter
	_ = json.Unmarshal(d.Page.Items, &rows)
	// Duplicate labels and ordinal holes are valid within one read.
	n := uint32(4)
	second := rows[0]
	second.Number = &n
	d.Page.Items, _ = json.Marshal(append(rows, second))
	d.Page.Limit, d.Page.Next = 2, nil
	if !validDocument(d, "pf-rules") {
		t.Fatal("duplicates/holes refused")
	}
	second.Number = rows[0].Number
	d.Page.Items, _ = json.Marshal(append(rows, second))
	if validDocument(d, "pf-rules") {
		t.Fatal("duplicate ordinal accepted")
	}
	_ = json.Unmarshal(vectors["empty"], &d)
	scan := uint32(8)
	d.Scanned = &scan
	if !validDocument(d, "pf-rules") {
		t.Fatal("all-unlabelled empty refused")
	}
	d.Section.State, d.Section.Latest = "future-state", "future-status"
	if !validDocument(d, "pf-rules") {
		t.Fatal("additive status refused")
	}
	_ = json.Unmarshal(vectors["missing"], &d)
	d.Section.State, d.Section.Latest = "future-state", "future-status"
	if !validDocument(d, "pf-rules") {
		t.Fatal("unknown absence refused")
	}
	zero := uint32(0)
	d.Scanned = &zero
	if validDocument(d, "pf-rules") {
		t.Fatal("missing scan became zero")
	}
	data := vectors["precision-page"]
	var calls atomic.Int32
	c, _, _ := clientFixture(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(data)
	})
	for _, q := range []url.Values{nil, {"limit": {"2"}}, {"generation": {strings.Repeat("b", 32) + ".1"}, "limit": {"1"}}, {"cursor": {"L3BmLXJ1bGVzfjAxMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwLjF-MX4x"}}} {
		if _, err := c.Read(t.Context(), "pf-rules", q); !errors.Is(err, ErrResponse) {
			t.Fatal("selection mismatch accepted")
		}
	}
	before := calls.Load()
	for _, raw := range []string{"limit=501", "cursor=x&limit=1", "limit=01", "generation=x", "limit=1&limit=2"} {
		q, _ := url.ParseQuery(raw)
		if _, err := c.Read(t.Context(), "pf-rules", q); !errors.Is(err, ErrQuery) {
			t.Fatal("invalid selector")
		}
	}
	if calls.Load() != before {
		t.Fatal("invalid selector reached backend")
	}
}

func FuzzRuleDocument(f *testing.F) {
	f.Add("<label>", "18446744073709551615", uint32(1), "ready", 1)
	f.Add("", "00", uint32(4096), "missing", -1)
	f.Fuzz(func(t *testing.T, label, counter string, number uint32, state string, limit int) {
		if len(label) > 256 || len(counter) > 128 || len(state) > 128 || !utf8.ValidString(label) {
			return
		}
		at := "2026-10-08T00:00:00Z"
		v := map[string]any{"version": 1, "observation": map[string]any{"generation": "01000000000000000000000000000000.1"},
			"section": map[string]any{"state": state, "latest_status": "ready", "count": 1, "facts_started": at, "facts_completed": at},
			"scope":   "main-labelled-only", "scanned": 4096, "page": map[string]any{"offset": 0, "limit": limit, "total": 1, "next_cursor": nil, "items": []any{map[string]any{"number": number, "label": label, "evaluations": counter, "packets_in": counter, "bytes_in": counter, "packets_out": counter, "bytes_out": counter, "state_creations": counter}}}}
		data, _ := json.Marshal(v)
		var d Document
		if json.Unmarshal(data, &d) != nil || !validDocument(d, "pf-rules") {
			return
		}
		d.DecodeRows("pf-rules")
		if len(d.RuleRows) != 1 || d.RuleRows[0].Label != label || d.RuleRows[0].BytesIn != counter || *d.RuleRows[0].Number != number {
			t.Fatal("accepted rule facts changed")
		}
		_, err := strconv.ParseUint(counter, 10, 64)
		if err != nil {
			t.Fatal("invalid integer accepted")
		}
	})
}
