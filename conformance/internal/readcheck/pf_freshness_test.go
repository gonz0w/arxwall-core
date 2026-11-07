// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestPFSuccessfulFactsRequireHonestReadTimeFreshness(t *testing.T) {
	for _, age := range []time.Duration{-time.Nanosecond, 0, 30 * time.Second, 30*time.Second + time.Nanosecond, 40 * time.Second} {
		v := pfExample(t, "ready-disabled-zero")
		obj(v["observation"])["as_of"] = timeValue(obj(v["pf"])["facts_completed"]).Add(age).Format(time.RFC3339Nano)
		fresh := age >= 0 && age <= 30*time.Second
		for _, state := range []string{"ready", "stale"} {
			obj(v["pf"])["state"] = state
			if pfSection(v, generation(v)) != (fresh == (state == "ready")) {
				t.Fatal("successful latest attempt confused with current freshness")
			}
		}
	}
	v := pfExample(t, "ready-disabled-zero")
	obj(v["pf"])["state"] = "stale"
	obj(v["observation"])["as_of"] = "2026-10-08T00:00:40Z"
	body := strings.Replace(disabledPFHTML, `class="badge">ready`, `class="badge">stale`, 1)
	body = strings.Replace(body, "</section>", "<p>These are retained PF readings.</p></section>", 1)
	if !pfHTML([]byte(body), v) || pfHTML([]byte(disabledPFHTML), v) {
		t.Fatal("aged successful facts require the stale badge and retained-facts explanation")
	}
}

func TestPFSelectionAllowsFreshnessOnlyAndRejectsSubstitutedImmutableFacts(t *testing.T) {
	before := pfExample(t, "ready-disabled-zero")
	aged := func() object {
		v := pfExample(t, "ready-disabled-zero")
		obj(v["observation"])["as_of"] = "2026-10-08T00:00:40Z"
		obj(v["pf"])["state"] = "stale"
		return v
	}
	if !pfSelectionUnchanged(before, aged()) || obj(before["pf"])["state"] != "ready" {
		t.Fatal("immutable selection changed or read-time projection refused")
	}
	for _, mutate := range []func(object){
		func(v object) { obj(obj(v["pf"])["facts"])["enabled"] = true },
		func(v object) { obj(obj(v["pf"])["facts"])["state_count"] = "1" },
		func(v object) { obj(v["pf"])["facts_completed"] = "2026-10-08T00:00:01Z" },
		func(v object) { obj(v["pf"])["attempt_started"] = "2026-10-07T23:59:59Z" },
		func(v object) { obj(v["pf"])["latest_status"] = "native-error" },
		func(v object) { obj(v["pf"])["count"] = json.Number("2") },
		func(v object) { obj(v["pf"])["additional"] = "substitution" },
		func(v object) { obj(v["observation"])["generation"] = "01000000000000000000000000000000.2" },
		func(v object) { obj(v["pf"])["state"] = "ready" },
	} {
		v := aged()
		mutate(v)
		if pfSelectionUnchanged(before, v) {
			t.Fatal("substituted data or fabricated freshness accepted")
		}
	}
}
