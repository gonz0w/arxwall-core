// SPDX-License-Identifier: BSD-3-Clause
package management

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"testing"

	"github.com/gonz0w/arxwall-core/internal/inventory"
	"github.com/gonz0w/arxwall-core/internal/observation"
	"github.com/gonz0w/arxwall-core/internal/platform/openbsd"
)

func publicRuleFixture() openbsd.PFRules {
	max := ^uint64(0)
	return openbsd.PFRules{Scope: "main-labelled-only", Scanned: 5, Counters: []openbsd.PFRuleCounter{
		{Number: 1, Label: "<label>", Evaluations: max, PacketsIn: max, BytesIn: max, PacketsOut: max, BytesOut: max, StateCreations: max},
		{Number: 3, Label: "<label>"},
	}}
}
func TestRulePublicPrecisionPagingCapabilityAndExpiry(t *testing.T) {
	h, f := testHandler()
	f.rulesConfigured = true
	f.view.PFRules = sectionFixture(publicRuleFixture())
	status := object(t, request(h, "GET", "/api/v1/status", nil))
	if status["implemented"].(map[string]any)["pf_rules"] != true || status["implemented"].(map[string]any)["pf"] != false {
		t.Fatal("capability coupling")
	}
	v := object(t, request(h, "GET", "/api/v1/observations/current/pf-rules?limit=1", nil))
	p := v["page"].(map[string]any)
	r := p["items"].([]any)[0].(map[string]any)
	for _, key := range []string{"evaluations", "packets_in", "bytes_in", "packets_out", "bytes_out", "state_creations"} {
		if r[key] != "18446744073709551615" {
			t.Fatal("precision", key)
		}
	}
	if v["scope"] != "main-labelled-only" || v["scanned"] != float64(5) || p["total"] != float64(2) || r["number"] != float64(1) || r["label"] != "<label>" {
		t.Fatal("scope/count/ordinal")
	}
	cursor := p["next_cursor"].(string)
	w := request(h, "GET", "/api/v1/observations/current/pf-rules?cursor="+url.QueryEscape(cursor), nil)
	row := object(t, w)["page"].(map[string]any)["items"].([]any)[0].(map[string]any)
	if w.Code != 200 || row["number"] != float64(3) || row["label"] != r["label"] || row["bytes_in"] != "0" {
		t.Fatal("holes/duplicates/zero lost")
	}
	summary := object(t, request(h, "GET", "/api/v1/observations/current", nil))["pf_rules"].(map[string]any)
	if summary["count"] != float64(2) || summary["scope"] != v["scope"] || summary["scanned"] != v["scanned"] {
		t.Fatal("summary differs")
	}
	before := f.reads
	for _, q := range []string{"limit=0", "limit=501", "limit=01", "limit=1&limit=2", "interface=em0", "socket=/bad", "cursor=" + cursor + "&limit=2"} {
		if request(h, "GET", "/api/v1/observations/current/pf-rules?"+q, nil).Code != 400 {
			t.Fatal("selector accepted", q)
		}
	}
	if request(h, "GET", "/api/v1/observations/current/routes?cursor="+cursor, nil).Code != 400 || f.reads != before {
		t.Fatal("invalid selection read")
	}
	if request(h, "GET", "/api/v1/observations/current/pf-rules", func(r *http.Request) { r.Header.Del("Authorization") }).Code != 401 {
		t.Fatal("auth bypass")
	}
	f.view.ID.Sequence++
	if request(h, "GET", "/api/v1/observations/current/pf-rules?cursor="+cursor, nil).Code != 410 {
		t.Fatal("generation fallback")
	}
	f.rulesConfigured = false
	if request(h, "GET", "/api/v1/observations/current/pf-rules", nil).Code != 501 {
		t.Fatal("unconfigured fabricated")
	}
}
func TestRulePublicMissingEmptyAndStale(t *testing.T) {
	h, f := testHandler()
	f.rulesConfigured = true
	f.view.PFRules = observation.Section[openbsd.PFRules]{State: observation.Missing, LatestStatus: inventory.PermissionDenied}
	v := object(t, request(h, "GET", "/api/v1/observations/current/pf-rules", nil))
	p := v["page"].(map[string]any)
	s := v["section"].(map[string]any)
	if v["scope"] != nil || v["scanned"] != nil || p["total"] != nil || p["items"] != nil || s["count"] != nil || s["facts_completed"] != nil {
		t.Fatal("missing fabricated")
	}
	f.view.PFRules = sectionFixture(openbsd.PFRules{Scope: "main-labelled-only", Scanned: 4, Counters: []openbsd.PFRuleCounter{}})
	v = object(t, request(h, "GET", "/api/v1/observations/current/pf-rules", nil))
	p = v["page"].(map[string]any)
	if v["scanned"] != float64(4) || p["total"] != float64(0) || len(p["items"].([]any)) != 0 {
		t.Fatal("unlabelled empty")
	}
	f.view.PFRules = sectionFixture(publicRuleFixture())
	f.view.PFRules.State = observation.Stale
	f.view.PFRules.LatestStatus = inventory.NativeError
	v = object(t, request(h, "GET", "/api/v1/observations/current/pf-rules", nil))
	s = v["section"].(map[string]any)
	if s["state"] != "stale" || s["latest_status"] != "native-error" || s["facts_completed"] == nil || v["scope"] == nil {
		t.Fatal("stale hidden")
	}
}
func TestRuleContractExamples(t *testing.T) {
	type vector struct {
		Name     string         `json:"name"`
		Target   string         `json:"target"`
		Status   int            `json:"status"`
		Response map[string]any `json:"response"`
	}
	actual := []vector{}
	for _, name := range []string{"precision-page", "empty", "missing", "stale", "summary", "unconfigured"} {
		h, f := testHandler()
		f.rulesConfigured = true
		f.view.PFRules = sectionFixture(publicRuleFixture())
		target := "/api/v1/observations/current/pf-rules?limit=1"
		switch name {
		case "empty":
			f.view.PFRules = sectionFixture(openbsd.PFRules{Scope: "main-labelled-only", Counters: []openbsd.PFRuleCounter{}})
		case "missing":
			f.view.PFRules = observation.Section[openbsd.PFRules]{State: observation.Missing, LatestStatus: inventory.NativeError}
		case "stale":
			f.view.PFRules.State = observation.Stale
			f.view.PFRules.LatestStatus = inventory.Timeout
		case "summary":
			target = "/api/v1/observations/current"
		case "unconfigured":
			f.rulesConfigured = false
		}
		w := request(h, "GET", target, nil)
		actual = append(actual, vector{name, target, w.Code, object(t, w)})
	}
	path := "../../docs/contracts/pf-rules-v1-examples.json"
	if *updateExamples {
		data, err := json.MarshalIndent(actual, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(data, '\n'), 0644); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var expected []vector
	if json.Unmarshal(data, &expected) != nil || !reflect.DeepEqual(actual, expected) {
		t.Fatal("rule examples differ")
	}
}
