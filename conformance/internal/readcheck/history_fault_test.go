// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"encoding/json"
	"testing"
)

func faultExample(t *testing.T) object {
	v := historyExample(t, "counter-failure")
	obj(v["history"])["interface"] = "lo0"
	return v
}
func TestNativeFailureHistoryOracleRejectsInventedFactsAndWrongSource(t *testing.T) {
	if !failedHistoryPoint(faultExample(t), "timeout") {
		t.Fatal("valid null gap refused")
	}
	for name, mutate := range map[string]func(object){
		"retained totals as new zero": func(v object) {
			obj(obj(v["history"])["samples"].([]any)[1])["totals"] = object{"received_bytes": "0", "sent_bytes": "0"}
		},
		"invented zero delta": func(v object) {
			obj(obj(v["history"])["samples"].([]any)[1])["delta"] = object{"received_bytes": "0", "sent_bytes": "0", "elapsed_ns": "1"}
		},
		"missing total": func(v object) { delete(obj(obj(v["history"])["samples"].([]any)[1]), "totals") },
		"old generation": func(v object) {
			obj(obj(v["history"])["samples"].([]any)[1])["generation"] = obj(obj(v["history"])["samples"].([]any)[0])["generation"]
		},
		"wrong interval":     func(v object) { obj(v["counters"])["attempt_started"] = "2026-10-08T00:00:08Z" },
		"ready relabel":      func(v object) { obj(obj(v["history"])["samples"].([]any)[1])["counter_status"] = "ready" },
		"bridged continuity": func(v object) { obj(obj(v["history"])["samples"].([]any)[1])["continuity"] = "continuous" },
		"missing identity":   func(v object) { obj(obj(v["history"])["samples"].([]any)[1])["identity"] = nil },
	} {
		t.Run(name, func(t *testing.T) {
			v := faultExample(t)
			mutate(v)
			if failedHistoryPoint(v, "timeout") {
				t.Fatal("contradictory failure accepted")
			}
		})
	}
	if failedHistoryPoint(faultExample(t), "permission-denied") {
		t.Fatal("wrong fault status accepted")
	}
}
func TestNativeCounterRetentionOracleRejectsPartialRowsAndRetimedFacts(t *testing.T) {
	ready := counterVector(t)
	for _, key := range []string{"attempt_started", "attempt_completed", "facts_started", "facts_completed"} {
		obj(ready["section"])[key] = "2026-10-08T00:00:00Z"
	}
	for _, key := range []string{"started", "completed", "as_of"} {
		obj(ready["observation"])[key] = "2026-10-08T00:00:00Z"
	}
	encoded, e := json.Marshal(ready)
	if e != nil {
		t.Fatal(e)
	}
	ready, e = decode(encoded)
	if e != nil {
		t.Fatal(e)
	}
	makeFailed := func() object {
		data, _ := json.Marshal(ready)
		v, e := decode(data)
		if e != nil {
			t.Fatal(e)
		}
		sec := obj(v["section"])
		sec["state"] = "stale"
		sec["latest_status"] = "malformed-output"
		sec["attempt_started"] = "2026-10-08T00:00:09Z"
		sec["attempt_completed"] = "2026-10-08T00:00:10Z"
		return v
	}
	if !retainedCounterFailure(makeFailed(), ready) {
		t.Fatal("retained exact facts refused")
	}
	for _, key := range []string{"facts_started", "facts_completed", "count"} {
		v := makeFailed()
		obj(v["section"])[key] = nil
		if retainedCounterFailure(v, ready) {
			t.Fatal("missing retained metadata accepted", key)
		}
	}
	v := makeFailed()
	obj(v["section"])["facts_completed"] = "2026-10-08T00:00:10Z"
	if retainedCounterFailure(v, ready) {
		t.Fatal("retimed facts accepted")
	}
	v = makeFailed()
	obj(v["page"])["items"] = []any{}
	if retainedCounterFailure(v, ready) {
		t.Fatal("partial replacement accepted")
	}
	v = makeFailed()
	obj(obj(v["page"])["items"].([]any)[0])["received_bytes"] = "0"
	if retainedCounterFailure(v, ready) {
		t.Fatal("zero substitution accepted")
	}
}

func TestPinnedFailureSectionsPermitFreshnessProjectionOnly(t *testing.T) {
	ready := obj(historyExample(t, "zero-delta")["counters"])
	stale := object{}
	for key, value := range ready {
		stale[key] = value
	}
	stale["state"] = "stale"
	if !sameFaultSection(ready, stale) {
		t.Fatal("allowed read-time freshness rejected")
	}
	for _, key := range []string{"latest_status", "attempt_started", "attempt_completed", "facts_started", "facts_completed", "count"} {
		changed := object{}
		for k, value := range stale {
			changed[k] = value
		}
		changed[key] = nil
		if sameFaultSection(ready, changed) {
			t.Fatal("selected metadata changed", key)
		}
	}
	stale["state"] = "future-state"
	if sameFaultSection(ready, stale) {
		t.Fatal("invalid projection accepted")
	}
}

func sourcePair(t *testing.T) (object, object) {
	t.Helper()
	v := historyExample(t, "zero-delta")
	obj(v["history"])["interface"] = "lo0"
	for _, point := range obj(v["history"])["samples"].([]any) {
		obj(obj(point)["identity"])["mtu"] = json.Number("32768")
	}
	raw := counterVector(t)
	raw["observation"] = v["observation"]
	raw["section"] = v["counters"]
	obj(v["counters"])["count"] = json.Number("2")
	// Re-decode the actual wire representation: nested JSON maps are not named
	// Go object literals, and genuine zero must retain its decimal-string type.
	data, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	v, e = decode(data)
	if e != nil {
		t.Fatal(e)
	}
	data, e = json.Marshal(raw)
	if e != nil {
		t.Fatal(e)
	}
	raw, e = decode(data)
	if e != nil {
		t.Fatal(e)
	}
	return v, raw
}
func TestNativeHistoryCounterSourceUsesDecodedExactPublicRows(t *testing.T) {
	v, raw := sourcePair(t)
	if !historyCounterSource(v, raw) {
		t.Fatal("decoded exact source with genuine zero refused")
	}
	for name, mutate := range map[string]func(object, object){
		"wrong total":            func(v, r object) { obj(obj(r["page"])["items"].([]any)[1])["received_bytes"] = "1" },
		"missing source":         func(v, r object) { obj(obj(r["page"])["items"].([]any)[1])["name"] = "vio1" },
		"duplicate source":       func(v, r object) { obj(obj(r["page"])["items"].([]any)[0])["name"] = "lo0" },
		"numeric zero":           func(v, r object) { obj(obj(r["page"])["items"].([]any)[1])["sent_bytes"] = json.Number("0") },
		"wrong mtu":              func(v, r object) { obj(obj(r["page"])["items"].([]any)[1])["mtu"] = json.Number("1500") },
		"wrong counter interval": func(v, r object) { obj(r["section"])["attempt_started"] = "2026-10-08T00:00:09Z" },
		"wrong generation":       func(v, r object) { obj(r["observation"])["generation"] = "02000000000000000000000000000000.2" },
		"failed source":          func(v, r object) { obj(r["section"])["latest_status"] = "timeout" },
	} {
		t.Run(name, func(t *testing.T) {
			v, r := sourcePair(t)
			mutate(v, r)
			if historyCounterSource(v, r) {
				t.Fatal("mismatched public source accepted")
			}
		})
	}
}
