// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"encoding/json"
	"strings"
	"testing"
)

func recreationVector(t *testing.T) object {
	t.Helper()
	v, _ := sourcePair(t)
	obj(v["history"])["interface"] = recreationName
	points := obj(v["history"])["samples"].([]any)
	// Start at the first observed name; no pre-creation history is invented.
	p := obj(points[len(points)-1])
	p["continuity"], p["delta"] = "baseline", nil
	obj(v["history"])["samples"] = []any{p}
	return timingClone(t, v)
}
func recreationVectorNext(t *testing.T, before object, mode string) object {
	t.Helper()
	v := identityVectorNext(t, before, mode)
	points := obj(v["history"])["samples"].([]any)
	p := obj(points[len(points)-1])
	if mode == "missing" {
		p["totals"], p["identity"], p["delta"], p["continuity"] = nil, nil, nil, "interface-missing"
	} else {
		p["totals"] = object{"received_bytes": "0", "sent_bytes": "0"}
	}
	return timingClone(t, v)
}
func TestNativeRecreationZeroBaselineMissingAndReusedIdentity(t *testing.T) {
	first := recreationVector(t)
	predecessor := text(obj(obj(first["history"])["samples"].([]any)[0])["generation"])
	// Wire vector's first sample is generation two.
	predecessor = strings.Split(predecessor, ".")[0] + ".1"
	continuous := recreationVectorNext(t, first, "continuous")
	missing := recreationVectorNext(t, continuous, "missing")
	repeated := recreationVectorNext(t, missing, "missing")
	recreated := recreationVectorNext(t, repeated, "baseline")
	resumed := recreationVectorNext(t, recreated, "continuous")
	if !recreationFirst(first, predecessor) || !recreationAppend(first, continuous, "continuous") || !recreationAppend(continuous, missing, "disappearance") || !recreationAppend(missing, repeated, "missing") || !recreationAppend(repeated, recreated, "baseline") || !recreationAppend(recreated, resumed, "continuous") {
		t.Fatal("honest native zero/absence/recreation path refused")
	}
	// A changed index is also a baseline. Neither reused nor changed index is a
	// required lifetime assertion; observed absence alone prevents rate bridging.
	changed := timingClone(t, recreated)
	points := obj(changed["history"])["samples"].([]any)
	obj(obj(points[len(points)-1])["identity"])["index"] = json.Number("9")
	if !recreationAppend(repeated, changed, "baseline") {
		t.Fatal("new index recreation refused")
	}
}
func TestNativeRecreationMissingFactsCannotBecomeZeroOrRetainedIdentity(t *testing.T) {
	first := recreationVector(t)
	missing := recreationVectorNext(t, first, "missing")
	for name, mutate := range map[string]func(object){
		"invented zero":     func(p object) { p["totals"] = object{"received_bytes": "0", "sent_bytes": "0"} },
		"retained identity": func(p object) { p["identity"] = obj(obj(first["history"])["samples"].([]any)[0])["identity"] },
		"invented delta": func(p object) {
			p["delta"] = object{"received_bytes": "0", "sent_bytes": "0", "elapsed_ns": "1000000000"}
		},
		"missing nullable field": func(p object) { delete(p, "totals") },
		"failed source":          func(p object) { p["counter_status"] = "permission-denied" },
		"lost inventory":         func(p object) { p["interface_status"] = "timeout" },
		"hidden gap":             func(p object) { p["continuity"] = "baseline" },
	} {
		t.Run(name, func(t *testing.T) {
			v := timingClone(t, missing)
			ps := obj(v["history"])["samples"].([]any)
			mutate(obj(ps[len(ps)-1]))
			if recreationAppend(first, v, "missing") {
				t.Fatal("dishonest absence accepted")
			}
		})
	}
}
func TestNativeRecreationRejectsSkippedBaselineAndModifiedPrefix(t *testing.T) {
	first := recreationVector(t)
	missing := recreationVectorNext(t, first, "missing")
	recreated := recreationVectorNext(t, missing, "baseline")
	later := recreationVectorNext(t, recreated, "continuous")
	if recreationAppend(missing, later, "baseline") || recreationAppend(first, recreated, "baseline") || recreationFirst(first, generation(first)) {
		t.Fatal("skipped first creation/recreation accepted")
	}
	repeated := recreationVectorNext(t, missing, "missing")
	if recreationAppend(first, repeated, "disappearance") || recreationAppend(missing, repeated, "disappearance") {
		t.Fatal("skipped first disappearance or missing predecessor accepted")
	}
	for name, mutate := range map[string]func(object){
		"changed prefix": func(v object) { obj(obj(v["history"])["samples"].([]any)[0])["continuity"] = "identity-changed" },
		"nonzero": func(v object) {
			ps := obj(v["history"])["samples"].([]any)
			obj(obj(ps[len(ps)-1])["totals"])["sent_bytes"] = "1"
		},
		"numeric zero": func(v object) {
			ps := obj(v["history"])["samples"].([]any)
			obj(obj(ps[len(ps)-1])["totals"])["sent_bytes"] = json.Number("0")
		},
		"bridged gap": func(v object) {
			ps := obj(v["history"])["samples"].([]any)
			p := obj(ps[len(ps)-1])
			p["continuity"] = "continuous"
			p["delta"] = object{"received_bytes": "0", "sent_bytes": "0", "elapsed_ns": "1000000000"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			v := timingClone(t, recreated)
			mutate(v)
			if recreationAppend(missing, v, "baseline") {
				t.Fatal("dishonest recreation accepted")
			}
		})
	}
	continuous := recreationVectorNext(t, first, "continuous")
	final := recreationVectorNext(t, continuous, "continuous")
	obj(obj(obj(final["history"])["samples"].([]any)[1])["delta"])["elapsed_ns"] = "999999999"
	if recreationAppend(first, final, "continuous") {
		t.Fatal("incorrect intermediate zero rate accepted")
	}
}
func TestNativeRecreationRequiresIndependentNativePresenceZeroAndClues(t *testing.T) {
	first := recreationVector(t)
	p := obj(obj(first["history"])["samples"].([]any)[0])
	index, _ := integer(obj(p["identity"])["index"], 1<<32-1)
	mtu, _ := integer(obj(p["identity"])["mtu"], 1<<32-1)
	row := kernelCounter{Name: recreationName, Index: index, MTU: mtu}
	missing := recreationVectorNext(t, first, "missing")
	if !recreationKernel(first, []kernelCounter{row}, true) || !recreationKernel(missing, nil, false) {
		t.Fatal("honest native zero/presence oracle refused")
	}
	for _, rows := range [][]kernelCounter{nil, {row, row}, {{Name: recreationName, Index: index + 1, MTU: mtu}}, {{Name: recreationName, Index: index, MTU: mtu + 1}}, {{Name: recreationName, Index: index, MTU: mtu, Sent: 1}}, {{Name: recreationName, Index: index, MTU: mtu, Received: 1}}} {
		if recreationKernel(first, rows, true) {
			t.Fatal("substituted/missing native zero source accepted")
		}
	}
	if recreationKernel(missing, []kernelCounter{row}, false) || recreationKernel(first, nil, false) {
		t.Fatal("public absence invented despite native presence")
	}
}
func TestNativeRecreationMissingPublicRowsAndExactSourceAttempts(t *testing.T) {
	first := recreationVector(t)
	missing := recreationVectorNext(t, first, "missing")
	points, _ := history(missing, recreationName, generation(missing))
	p := points[len(points)-1]
	raw := timingClone(t, object{"version": json.Number("1"), "observation": missing["observation"], "section": missing["counters"], "page": object{"total": json.Number("0"), "offset": json.Number("0"), "limit": json.Number("500"), "items": []any{}, "next_cursor": nil}})
	obj(missing["counters"])["count"] = json.Number("0")
	obj(raw["section"])["count"] = json.Number("0")
	if !historyCounterSource(missing, raw) || !interfaceHistoryIdentity(missing, p, nil) {
		t.Fatal("genuine ready-source absence refused")
	}
	row := object{"name": recreationName, "mtu": json.Number("32768"), "received_bytes": "0", "sent_bytes": "0"}
	if interfaceHistoryIdentity(missing, p, []object{row}) {
		t.Fatal("present public interface borrowed for missing history")
	}
	bad := timingClone(t, raw)
	obj(bad["section"])["count"] = json.Number("1")
	obj(bad["page"])["total"], obj(bad["page"])["items"] = json.Number("1"), []any{row}
	present := timingClone(t, missing)
	obj(present["counters"])["count"] = json.Number("1")
	if historyCounterSource(present, bad) {
		t.Fatal("missing history accepts present counter source")
	}
	bad = timingClone(t, raw)
	obj(bad["section"])["attempt_started"] = obj(points[0])["counter_started"]
	if historyCounterSource(missing, bad) {
		t.Fatal("borrowed source interval accepted")
	}
}
