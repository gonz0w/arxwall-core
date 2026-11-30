// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"encoding/json"
	"html"
	"strings"
	"time"
)

const namedResource = "/api/v1/observations/current/service-checks"
const namedPage = "/system/checks"
const namedKind = "independent-named-service-check-consumers-not-daemon-composition-or-m1"

var namedStages = []string{
	"named-unconfigured-core-api-cli-console-and-unknown-service-health",
	"named-core-auth-method-body-and-literal-selector-denials",
	"named-published-vectors-cli-original-bytes-and-one-read",
	"named-compiled-console-full-fragment-results-freshness-and-times",
	"named-compiled-consumer-query-auth-and-refresh-boundaries",
	"named-future-values-escaped-and-never-success",
	"named-malformed-evidence-and-generation-mismatch-refused",
	"named-owned-product-and-listener-cleanup",
}

type namedVector struct {
	Name, Target string
	Status       int
	Response     json.RawMessage
}

func namedVectors() ([]namedVector, error) {
	data, e := publicFixtures.ReadFile("fixtures/service-checks-v1-examples.json")
	var packet struct{ Fixtures []namedVector }
	if e != nil || json.Unmarshal(data, &packet) != nil || len(packet.Fixtures) != 18 {
		return nil, errContract
	}
	return packet.Fixtures, nil
}
func namedReport(v object, selected string) bool {
	if len(v) != 5 || !observation(v, selected) || v["scope"] != "local-daemon-report" || !section(v["section"]) {
		return false
	}
	s := obj(v["section"])
	checks, ok := v["checks"].([]any)
	if len(s) != 7 || !ok || len(checks) != 1 || len(obj(checks[0])) != 3 {
		return false
	}
	c := obj(checks[0])
	if c["id"] != "ntpd.clock-synchronized" || c["service"] != "ntpd" {
		return false
	}
	switch s["latest_status"] {
	case "ready", "unsupported", "permission-denied", "timeout", "malformed-output", "limit-exceeded", "native-error", "canceled", "not-collected":
	default:
		return false
	}
	if timeValue(s["attempt_completed"]).Before(timeValue(s["attempt_started"])) {
		return false
	}
	if s["state"] == "missing" {
		return c["result"] == "unknown" && s["latest_status"] != "ready"
	}
	if s["count"] != json.Number("1") || c["result"] != "satisfied" && c["result"] != "unsatisfied" || timeValue(s["facts_completed"]).Before(timeValue(s["facts_started"])) {
		return false
	}
	if s["latest_status"] == "ready" && (s["facts_started"] != s["attempt_started"] || s["facts_completed"] != s["attempt_completed"]) {
		return false
	}
	if s["state"] == "ready" {
		age := timeValue(obj(v["observation"])["as_of"]).Sub(timeValue(s["facts_completed"]))
		return s["latest_status"] == "ready" && age >= 0 && age <= 30*time.Second
	}
	return s["state"] == "stale"
}
func namedLabel(v object) string {
	s := obj(v["section"])
	result := "Unknown"
	if namedReport(v, "") && s["count"] != nil {
		if obj(v["checks"].([]any)[0])["result"] == "satisfied" {
			result = "Reported synchronized"
		} else {
			result = "Reported unsynchronized"
		}
	}
	if s["state"] == "stale" {
		result = "Stale · " + result
	}
	return result
}
func namedHTML(data []byte, v object) bool {
	body := string(data)
	s := obj(v["section"])
	if !safeHTMLScripts(data) || htmlGeneration(data) != generation(v) || !strings.Contains(body, `<h2>ntpd reports clock synchronized</h2>`) || !strings.Contains(body, `<p class="badge">`+namedLabel(v)+`</p>`) {
		return false
	}
	for _, p := range []string{"Local daemon report", "health and enablement remain unknown", "Optional absence is not an appliance alarm", `/system/services?generation=` + generation(v), `/system/checks?generation=` + generation(v)} {
		if !strings.Contains(body, p) {
			return false
		}
	}
	values := map[string]string{"Freshness": text(s["state"]), "Latest collection result": text(s["latest_status"])}
	for label, key := range map[string]string{"Latest attempt started": "attempt_started", "Latest attempt completed": "attempt_completed", "Facts started": "facts_started", "Facts completed": "facts_completed"} {
		value := "Unavailable"
		if s[key] != nil {
			value = timeValue(s[key]).UTC().Format("2006-01-02 15:04:05.999999999 UTC")
		}
		values[label] = value
	}
	for label, value := range values {
		if !strings.Contains(body, "<dt>"+label+"</dt><dd>"+html.EscapeString(value)+"</dd>") {
			return false
		}
	}
	return true
}
func namedFailureHTML(data []byte, code string) bool {
	return safeHTMLScripts(data) && strings.Contains(string(data), `role="alert"`) && strings.Contains(string(data), html.EscapeString(code)) && strings.Contains(string(data), `href="/system/checks"`) && !strings.Contains(string(data), "ntpd reports clock synchronized") && htmlGeneration(data) == ""
}

func namedMutations() []func(object) {
	return []func(object){
		func(v object) { v["scope"] = "host-process-names" },
		func(v object) { delete(v, "checks") },
		func(v object) { v["checks"] = nil },
		func(v object) { v["checks"] = []any{} },
		func(v object) { v["checks"] = append(v["checks"].([]any), v["checks"].([]any)[0]) },
		func(v object) { obj(v["checks"].([]any)[0])["id"] = "other" },
		func(v object) { obj(v["checks"].([]any)[0])["service"] = "sshd" },
		func(v object) { obj(v["checks"].([]any)[0])["result"] = "unknown" },
		func(v object) { obj(v["checks"].([]any)[0])["result"] = "" },
		func(v object) { obj(v["checks"].([]any)[0])["result"] = json.Number("1") },
		func(v object) { obj(v["section"])["count"] = nil },
		func(v object) { obj(v["section"])["count"] = json.Number("0") },
		func(v object) { obj(v["section"])["facts_completed"] = nil },
		func(v object) { obj(v["section"])["facts_completed"] = "2026-10-14T00:00:00Z" },
		func(v object) { obj(v["section"])["state"] = "missing" },
		func(v object) { obj(v["section"])["latest_status"] = "timeout" },
		func(v object) { obj(v["observation"])["as_of"] = "2026-10-15T00:01:00Z" },
	}
}
