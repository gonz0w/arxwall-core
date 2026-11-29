// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"encoding/json"
	"html"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type pfFacts struct {
	enabled bool
	states  string
}

func pfSection(v object, selected string) bool {
	if !observation(v, selected) || !section(v["pf"]) {
		return false
	}
	p := obj(v["pf"])
	f, present := p["facts"]
	if !present || timeValue(p["attempt_started"]).After(timeValue(p["attempt_completed"])) || timeValue(p["attempt_completed"]).After(timeValue(obj(v["observation"])["completed"])) {
		return false
	}
	if p["state"] == "missing" {
		return f == nil && p["latest_status"] != "ready"
	}
	if p["count"] != json.Number("1") || obj(f) == nil {
		return false
	}
	if _, ok := obj(f)["enabled"].(bool); !ok || !decimal(obj(f)["state_count"]) {
		return false
	}
	if timeValue(p["facts_started"]).After(timeValue(p["facts_completed"])) || timeValue(p["facts_completed"]).After(timeValue(p["attempt_completed"])) {
		return false
	}
	if p["latest_status"] == "ready" {
		if p["facts_started"] != p["attempt_started"] || p["facts_completed"] != p["attempt_completed"] {
			return false
		}
		// This native candidate profile projects successful facts as fresh for
		// thirty seconds. State is read-time freshness, not immutable fact data.
		age := timeValue(obj(v["observation"])["as_of"]).Sub(timeValue(p["facts_completed"]))
		fresh := age >= 0 && age <= 30*time.Second
		return fresh && p["state"] == "ready" || !fresh && p["state"] == "stale"
	}
	return p["state"] == "stale"
}
func pfValues(v object) pfFacts {
	f := obj(obj(v["pf"])["facts"])
	enabled, _ := f["enabled"].(bool)
	return pfFacts{enabled, text(f["state_count"])}
}

// This parser is independent of Core's libc read and public DTOs. A surrounding
// stable-before/after comparison deals with ordinary native PF state churn.
func pfOracle(data []byte) (pfFacts, bool) {
	if len(data) == 0 || len(data) > 2<<20 {
		return pfFacts{}, false
	}
	var out pfFacts
	enabled, states := false, false
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 1 && fields[0] == "Status:" {
			if len(fields) < 2 || enabled || fields[1] != "Enabled" && fields[1] != "Disabled" {
				return out, false
			}
			enabled = true
			out.enabled = fields[1] == "Enabled"
		}
		if len(fields) >= 2 && fields[0] == "current" && fields[1] == "entries" {
			if len(fields) != 3 || states {
				return out, false
			}
			n, e := strconv.ParseUint(fields[2], 10, 64)
			if e != nil || strconv.FormatUint(n, 10) != fields[2] {
				return out, false
			}
			states = true
			out.states = fields[2]
		}
	}
	return out, enabled && states
}

var pfRegionRE = regexp.MustCompile(`(?s)<section class="section" aria-label="PF observation">(.*?)</section>`)
var pfCellRE = regexp.MustCompile(`(?s)<div><dt>(.*?)</dt><dd(?:\s[^>]*)?>(.*?)</dd></div>`)

func pfHTML(data []byte, v object) bool {
	if len(data) > 2<<20 || !pfSection(v, generation(v)) || htmlGeneration(data) != generation(v) || !safeHTMLScripts(data) {
		return false
	}
	regions := pfRegionRE.FindAllSubmatch(data, -1)
	if len(regions) != 1 {
		return false
	}
	body := string(regions[0][1])
	p := obj(v["pf"])
	want := map[string]string{"Latest collection result": text(p["latest_status"]), "Latest attempt started": displayedTime(p["attempt_started"]), "Latest attempt completed": displayedTime(p["attempt_completed"]), "Facts started": "Unavailable", "Facts completed": "Unavailable"}
	if p["facts"] != nil {
		f := pfValues(v)
		state := "Disabled"
		if f.enabled {
			state = "Enabled"
		}
		want["Last observed PF state"] = state
		want["Recorded state count"] = f.states
		want["Facts started"] = displayedTime(p["facts_started"])
		want["Facts completed"] = displayedTime(p["facts_completed"])
	} else if !strings.Contains(body, "No disabled state or zero count is inferred.") {
		return false
	}
	if p["state"] == "stale" && !strings.Contains(body, "These are retained PF readings.") {
		return false
	}
	if !strings.Contains(body, `<span class="badge">`+html.EscapeString(text(p["state"]))+`</span>`) {
		return false
	}
	cells := pfCellRE.FindAllStringSubmatch(body, -1)
	if len(cells) != len(want) {
		return false
	}
	for _, cell := range cells {
		key := html.UnescapeString(stripTagsRE.ReplaceAllString(cell[1], ""))
		value := html.UnescapeString(stripTagsRE.ReplaceAllString(cell[2], ""))
		expected, ok := want[key]
		if !ok || value != expected {
			return false
		}
		delete(want, key)
	}
	return len(want) == 0
}

// Read-time AsOf/health/state may advance; the selected generation's entire PF
// attempt, count, facts and fact timestamps (including additive keys) must not.
func pfSelectionUnchanged(before, after object) bool {
	if !pfSection(before, generation(before)) || !pfSection(after, generation(before)) {
		return false
	}
	immutable := func(v object) object {
		out := object{}
		for k, value := range obj(v["pf"]) {
			if k != "state" {
				out[k] = value
			}
		}
		return out
	}
	return reflect.DeepEqual(immutable(before), immutable(after))
}

// Project only read-time freshness over the actual HTML request bracket.
func pfPageDuring(r response, selected object, before, after time.Time, fragment bool) bool {
	if r.status != 200 || !strings.HasPrefix(r.header.Get("Content-Type"), "text/html") ||
		strings.Contains(string(r.body), "<!doctype html>") == fragment || after.Before(before) {
		return false
	}
	if fragment && !workspaceFragment(r) || !fragment && r.header.Get("X-Arxwall-Fragment") != "" {
		return false
	}
	// Read-time freshness may cross its exact 30-second boundary during a request.
	// Accept only a projection at one of the bracket endpoints; facts stay exact.
	for _, at := range []time.Time{before, after} {
		v, p, o := object{}, object{}, object{}
		for k, x := range selected {
			v[k] = x
		}
		for k, x := range obj(selected["pf"]) {
			p[k] = x
		}
		for k, x := range obj(selected["observation"]) {
			o[k] = x
		}
		o["as_of"] = at.UTC().Format(time.RFC3339Nano)
		age := at.Sub(timeValue(p["facts_completed"]))
		if p["facts"] != nil {
			p["state"] = "stale"
			if p["latest_status"] == "ready" && age >= 0 && age <= 30*time.Second {
				p["state"] = "ready"
			}
		}
		v["observation"], v["pf"] = o, p
		if pfHTML(r.body, v) {
			return true
		}
	}
	return false
}
