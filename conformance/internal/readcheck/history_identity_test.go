// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"encoding/json"
	"testing"
	"time"
)

func identityVectorNext(t *testing.T, before object, mode string) object {
	t.Helper()
	v := timingClone(t, before)
	points := obj(v["history"])["samples"].([]any)
	p := obj(timingClone(t, object{"version": json.Number("1"), "point": points[len(points)-1]})["point"])
	end := timeValue(p["counter_completed"]).Add(time.Second).Format(time.RFC3339Nano)
	p["generation"] = nextHistoryGeneration(generation(before))
	for _, key := range []string{"counter_started", "counter_completed", "interface_started", "interface_completed"} {
		p[key] = end
	}
	p["delta"] = nil
	if mode == "denied" {
		p["interface_status"], p["identity"], p["continuity"] = "permission-denied", nil, "identity-unavailable"
	} else {
		p["interface_status"], p["identity"], p["continuity"] = "ready", obj(points[0])["identity"], "baseline"
		if mode == "continuous" {
			p["continuity"] = "continuous"
			p["delta"] = object{"received_bytes": "0", "sent_bytes": "0", "elapsed_ns": "1000000000"}
		}
	}
	obj(v["history"])["samples"] = append(points, p)
	obj(v["observation"])["generation"] = p["generation"]
	for _, key := range []string{"started", "completed", "as_of"} {
		obj(v["observation"])[key] = end
	}
	for _, key := range []string{"attempt_started", "attempt_completed", "facts_started", "facts_completed"} {
		obj(v["counters"])[key] = end
	}
	sec := obj(v["interfaces"])
	sec["attempt_started"], sec["attempt_completed"] = end, end
	if mode == "denied" {
		sec["state"], sec["latest_status"] = "stale", "permission-denied"
	} else {
		sec["state"], sec["latest_status"], sec["facts_started"], sec["facts_completed"] = "ready", "ready", end, end
	}
	return timingClone(t, v)
}
func identityVectors(t *testing.T) (object, object) {
	t.Helper()
	before, _ := sourcePair(t)
	obj(before["interfaces"])["count"] = json.Number("1")
	return before, identityVectorNext(t, before, "denied")
}
func TestNativeIdentityUnavailableKeepsExactTotalsAndRefusesRetainedClues(t *testing.T) {
	before, denied := identityVectors(t)
	if !identityGapAppend(before, denied) {
		t.Fatal("explicit native-ready counter / missing-identity gap refused")
	}
	points, _ := history(denied, "lo0", generation(denied))
	point := points[len(points)-1]
	if !identityUnavailablePoint(point) || !counterIdentityAvailability(point, json.Number("32768")) {
		t.Fatal("honest raw totals with explicit null identity refused")
	}
	for name, mutate := range map[string]func(object){
		"retained identity": func(p object) { p["identity"] = obj(obj(before["history"])["samples"].([]any)[0])["identity"] },
		"invented rate": func(p object) {
			p["delta"] = object{"received_bytes": "0", "sent_bytes": "0", "elapsed_ns": "1000000000"}
		},
		"missing identity field": func(p object) { delete(p, "identity") },
		"missing delta field":    func(p object) { delete(p, "delta") },
		"lost totals":            func(p object) { p["totals"] = nil },
		"numeric zero":           func(p object) { obj(p["totals"])["sent_bytes"] = json.Number("0") },
		"counter failure":        func(p object) { p["counter_status"] = "timeout" },
		"interface relabel":      func(p object) { p["interface_status"] = "ready" },
		"counter gap relabel":    func(p object) { p["continuity"] = "counter-unavailable" },
	} {
		t.Run(name, func(t *testing.T) {
			p := obj(timingClone(t, object{"version": json.Number("1"), "point": point})["point"])
			mutate(p)
			if identityUnavailablePoint(p) {
				t.Fatal("dishonest identity gap accepted")
			}
		})
	}
}
func TestNativeIdentityGapPrefixAndEveryAppendedPointAreMandatory(t *testing.T) {
	before, denied := identityVectors(t)
	repeated := identityVectorNext(t, denied, "denied")
	if !identityGapAppend(before, repeated) || !identityGapAppend(denied, repeated) {
		t.Fatal("repeated denial refused")
	}
	changed := timingClone(t, repeated)
	obj(obj(obj(changed["history"])["samples"].([]any)[0])["totals"])["received_bytes"] = "1"
	if identityGapAppend(before, changed) {
		t.Fatal("changed prefix accepted")
	}
	changed = timingClone(t, repeated)
	obj(obj(changed["history"])["samples"].([]any)[2])["continuity"] = "baseline"
	if identityGapAppend(before, changed) {
		t.Fatal("invalid first gap hidden behind valid latest gap")
	}
	changed = timingClone(t, denied)
	id := "01000000000000000000000000000000.4"
	obj(changed["observation"])["generation"] = id
	obj(obj(changed["history"])["samples"].([]any)[2])["generation"] = id
	if identityGapAppend(before, changed) {
		t.Fatal("skipped publication accepted")
	}
}
func identityInterfaceVector(t *testing.T, v object) object {
	t.Helper()
	p := obj(obj(v["history"])["samples"].([]any)[0])
	row := object{"name": "lo0", "addresses": []any{object{"ip": "::1", "prefix_length": json.Number("128")}}}
	for _, key := range []string{"index", "mtu", "routing_domain", "flags"} {
		row[key] = obj(p["identity"])[key]
	}
	return timingClone(t, object{"version": json.Number("1"), "observation": v["observation"], "section": v["interfaces"], "page": object{"total": json.Number("1"), "offset": json.Number("0"), "limit": json.Number("500"), "items": []any{row}, "next_cursor": nil}})
}
func TestNativeIdentityRetentionAndPageParityRejectRetimedOrPartialInventory(t *testing.T) {
	before, denied := identityVectors(t)
	readyPage, failedPage := identityInterfaceVector(t, before), identityInterfaceVector(t, denied)
	if !retainedInterfaceFailure(failedPage, readyPage) || !sameFaultInventoryPage(failedPage, timingClone(t, failedPage), "interfaces") {
		t.Fatal("exact retained source/page refused")
	}
	for name, mutate := range map[string]func(object){
		"retimed facts":   func(v object) { obj(v["section"])["facts_completed"] = obj(v["section"])["attempt_completed"] },
		"missing count":   func(v object) { obj(v["section"])["count"] = nil },
		"changed clue":    func(v object) { obj(obj(v["page"])["items"].([]any)[0])["index"] = json.Number("2") },
		"changed address": func(v object) { obj(obj(v["page"])["items"].([]any)[0])["addresses"] = []any{} },
		"missing rows":    func(v object) { obj(v["page"])["items"] = []any{} },
		"fresh relabel":   func(v object) { obj(v["section"])["state"] = "ready" },
		"wrong failure":   func(v object) { obj(v["section"])["latest_status"] = "timeout" },
	} {
		t.Run(name, func(t *testing.T) {
			v := timingClone(t, failedPage)
			mutate(v)
			if retainedInterfaceFailure(v, readyPage) {
				t.Fatal("dishonest retained interface facts accepted")
			}
			if sameFaultInventoryPage(failedPage, v, "interfaces") {
				t.Fatal("different CLI facts accepted")
			}
		})
	}
}
func TestNativeIdentitySourceRequiresNullCluesAndExactCounterRows(t *testing.T) {
	before, denied := identityVectors(t)
	raw := counterVector(t)
	raw["observation"], raw["section"] = denied["observation"], denied["counters"]
	if !historyCounterSource(denied, raw) {
		t.Fatal("ready native raw counters / unavailable identity refused")
	}
	rows, _, _ := page(identityInterfaceVector(t, denied), "interfaces", generation(denied))
	points, _ := history(denied, "lo0", generation(denied))
	if !interfaceHistoryIdentity(denied, points[len(points)-1], rows) {
		t.Fatal("stale inventory must not supply new identity")
	}
	for name, mutate := range map[string]func(object, object){
		"zero substitution": func(v, r object) { obj(obj(r["page"])["items"].([]any)[1])["received_bytes"] = "1" },
		"wrong source":      func(v, r object) { obj(obj(r["page"])["items"].([]any)[1])["name"] = "em1" },
		"wrong interval":    func(v, r object) { obj(r["section"])["attempt_started"] = "2026-10-08T00:00:09Z" },
		"retained identity": func(v, r object) {
			obj(obj(v["history"])["samples"].([]any)[2])["identity"] = obj(obj(before["history"])["samples"].([]any)[0])["identity"]
		},
	} {
		t.Run(name, func(t *testing.T) {
			v, r := timingClone(t, denied), timingClone(t, raw)
			mutate(v, r)
			if historyCounterSource(v, r) {
				t.Fatal("wrong native source or reused identity accepted")
			}
		})
	}
	readyPoints, _ := history(before, "lo0", generation(before))
	readyRows, _, _ := page(identityInterfaceVector(t, before), "interfaces", generation(before))
	if !interfaceHistoryIdentity(before, readyPoints[len(readyPoints)-1], readyRows) {
		t.Fatal("ready identity refused")
	}
	readyPoints[len(readyPoints)-1]["identity"] = nil
	if interfaceHistoryIdentity(before, readyPoints[len(readyPoints)-1], readyRows) {
		t.Fatal("ready source lost identity")
	}
}
func TestNativeIdentityRecoveryEstablishesExactBaselineBeforeContinuousRate(t *testing.T) {
	_, denied := identityVectors(t)
	recovered := identityVectorNext(t, denied, "baseline")
	if !identityRecoveryBaseline(denied, recovered) {
		t.Fatal("first ready identity recovery refused")
	}
	resumed := identityVectorNext(t, recovered, "continuous")
	points, e := history(resumed, "lo0", generation(resumed))
	if e != nil || !continuousPair(points[len(points)-2], points[len(points)-1]) {
		t.Fatal("eligible post-baseline pair refused")
	}
	changed := timingClone(t, recovered)
	p := obj(obj(changed["history"])["samples"].([]any)[3])
	p["continuity"], p["delta"] = "continuous", object{"received_bytes": "0", "sent_bytes": "0", "elapsed_ns": "1000000000"}
	if identityRecoveryBaseline(denied, changed) {
		t.Fatal("slope bridged unknown identity")
	}
	changed = timingClone(t, recovered)
	obj(obj(obj(changed["history"])["samples"].([]any)[2])["totals"])["sent_bytes"] = "1"
	if identityRecoveryBaseline(denied, changed) {
		t.Fatal("recovery replaced old gap")
	}
}
