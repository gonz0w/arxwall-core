// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func initialIdentityVector(t *testing.T) (object, object) {
	t.Helper()
	ready, _ := sourcePair(t)
	v := timingClone(t, ready)
	p := obj(obj(v["history"])["samples"].([]any)[0])
	clues := timingClone(t, object{"version": json.Number("1"), "clues": p["identity"]})["clues"]
	p["interface_status"], p["identity"], p["delta"], p["continuity"] = "permission-denied", nil, nil, "identity-unavailable"
	obj(v["history"])["samples"] = []any{p}
	obj(v["observation"])["generation"] = p["generation"]
	for _, key := range []string{"started", "completed", "as_of"} {
		obj(v["observation"])[key] = p["counter_completed"]
	}
	for _, resource := range []string{"interfaces", "counters"} {
		sec := obj(v[resource])
		prefix := "interface"
		if resource == "counters" {
			prefix = "counter"
		}
		sec["attempt_started"], sec["attempt_completed"] = p[prefix+"_started"], p[prefix+"_completed"]
		if resource == "interfaces" {
			sec["state"], sec["latest_status"], sec["facts_started"], sec["facts_completed"], sec["count"] = "missing", "permission-denied", nil, nil, nil
		} else {
			sec["facts_started"], sec["facts_completed"] = sec["attempt_started"], sec["attempt_completed"]
		}
	}
	return timingClone(t, v), obj(clues)
}
func initialInventoryVector(t *testing.T, v object) object {
	t.Helper()
	return timingClone(t, object{"version": json.Number("1"), "observation": v["observation"], "section": v["interfaces"], "page": object{"total": nil, "offset": json.Number("0"), "limit": json.Number("500"), "items": nil, "next_cursor": nil}})
}
func TestNativeInitialIdentityMissingInventoryHasNoInventedFactsOrCount(t *testing.T) {
	v, _ := initialIdentityVector(t)
	inventory := initialInventoryVector(t, v)
	points, e := history(v, "lo0", generation(v))
	if e != nil || !initialIdentityHistory(v) || !initialIdentityInventory(inventory) || !interfaceHistoryIdentity(v, points[0], nil) {
		t.Fatal("honest startup uncertainty refused")
	}
	for name, mutate := range map[string]func(object){
		"zero count":               func(v object) { obj(v["section"])["count"] = json.Number("0") },
		"borrowed facts":           func(v object) { obj(v["section"])["facts_started"] = obj(v["section"])["attempt_started"] },
		"borrowed completion":      func(v object) { obj(v["section"])["facts_completed"] = obj(v["section"])["attempt_completed"] },
		"invented empty inventory": func(v object) { obj(v["page"])["total"], obj(v["page"])["items"] = json.Number("0"), []any{} },
		"invented rows":            func(v object) { obj(v["page"])["items"] = []any{object{"name": "lo0"}} },
		"fresh relabel":            func(v object) { obj(v["section"])["state"] = "ready" },
		"wrong denial":             func(v object) { obj(v["section"])["latest_status"] = "timeout" },
		"missing count key":        func(v object) { delete(obj(v["section"]), "count") },
	} {
		t.Run(name, func(t *testing.T) {
			bad := timingClone(t, inventory)
			mutate(bad)
			if initialIdentityInventory(bad) {
				t.Fatal("invented initial inventory accepted")
			}
		})
	}
	bad := timingClone(t, v)
	obj(bad["interfaces"])["state"] = "ready"
	if interfaceHistoryIdentity(bad, points[0], nil) {
		t.Fatal("missing identity with ready inventory accepted")
	}
}
func TestNativeInitialIdentityEveryGapStartsAtSequenceOne(t *testing.T) {
	first, _ := initialIdentityVector(t)
	second := identityVectorNext(t, first, "denied")
	// There have been no successful facts; a new failed attempt stays missing.
	obj(second["interfaces"])["state"] = "missing"
	third := identityVectorNext(t, second, "denied")
	obj(third["interfaces"])["state"] = "missing"
	if !initialIdentityHistory(third) || !identityGapAppend(first, third) {
		t.Fatal("honest initial repeated gaps refused")
	}
	for name, mutate := range map[string]func(object){
		"dropped first": func(v object) { obj(v["history"])["samples"] = obj(v["history"])["samples"].([]any)[1:] },
		"invalid first": func(v object) { obj(obj(v["history"])["samples"].([]any)[0])["continuity"] = "baseline" },
		"invented identity": func(v object) {
			obj(obj(v["history"])["samples"].([]any)[1])["identity"] = object{"index": json.Number("1")}
		},
		"lost initial total": func(v object) { obj(obj(v["history"])["samples"].([]any)[0])["totals"] = nil },
		"foreign context": func(v object) {
			obj(obj(v["history"])["samples"].([]any)[0])["generation"] = "02000000000000000000000000000000.1"
		},
		"skipped intermediate": func(v object) {
			p := obj(v["history"])["samples"].([]any)
			obj(v["history"])["samples"] = []any{p[0], p[2]}
		},
	} {
		t.Run(name, func(t *testing.T) {
			bad := timingClone(t, third)
			mutate(bad)
			if initialIdentityHistory(bad) {
				t.Fatal("dishonest initial history accepted")
			}
		})
	}
	bad := timingClone(t, third)
	obj(obj(obj(bad["history"])["samples"].([]any)[0])["totals"])["received_bytes"] = "1"
	if identityGapAppend(first, bad) {
		t.Fatal("prior initial counter total replaced")
	}
}
func TestNativeInitialIdentityExactCounterSourceWithoutInventoryClues(t *testing.T) {
	first, clues := initialIdentityVector(t)
	raw := counterVector(t)
	raw["observation"], raw["section"] = first["observation"], first["counters"]
	if !historyCounterSource(first, raw) {
		t.Fatal("native-ready zero source refused because inventory is missing")
	}
	for name, mutate := range map[string]func(object, object){
		"borrowed identity": func(v, r object) { obj(obj(v["history"])["samples"].([]any)[0])["identity"] = clues },
		"invented slope": func(v, r object) {
			obj(obj(v["history"])["samples"].([]any)[0])["delta"] = object{"received_bytes": "0", "sent_bytes": "0", "elapsed_ns": "1"}
		},
		"substituted zero": func(v, r object) { obj(obj(r["page"])["items"].([]any)[1])["sent_bytes"] = "1" },
		"later interval":   func(v, r object) { obj(r["section"])["attempt_completed"] = "2026-10-08T00:00:20Z" },
	} {
		t.Run(name, func(t *testing.T) {
			v, r := timingClone(t, first), timingClone(t, raw)
			mutate(v, r)
			if historyCounterSource(v, r) {
				t.Fatal("wrong source/initial identity accepted")
			}
		})
	}
}
func TestNativeInitialIdentityRecoveryCannotBridgeOrSkipFirstReadyPoint(t *testing.T) {
	first, clues := initialIdentityVector(t)
	second := identityVectorNext(t, first, "denied")
	obj(second["interfaces"])["state"] = "missing"
	recovered := identityVectorNext(t, second, "baseline")
	p := obj(obj(recovered["history"])["samples"].([]any)[2])
	p["identity"] = clues
	obj(recovered["interfaces"])["count"] = json.Number("1")
	if !identityRecoveryBaseline(second, recovered) {
		t.Fatal("first native identity baseline refused")
	}
	resumed := identityVectorNext(t, recovered, "continuous")
	obj(obj(resumed["history"])["samples"].([]any)[3])["identity"] = clues
	points, e := history(resumed, "lo0", generation(resumed))
	if e != nil || !continuousPair(points[2], points[3]) {
		t.Fatal("post-baseline continuous zero refused")
	}
	bad := timingClone(t, recovered)
	obj(obj(bad["history"])["samples"].([]any)[2])["continuity"] = "continuous"
	if identityRecoveryBaseline(second, bad) {
		t.Fatal("unknown-identity gap bridged")
	}
	if identityRecoveryBaseline(second, resumed) {
		t.Fatal("later ready point substituted for first baseline")
	}
	bad = timingClone(t, recovered)
	obj(obj(bad["history"])["samples"].([]any)[0])["identity"] = clues
	if identityRecoveryBaseline(second, bad) {
		t.Fatal("recovery retroactively invented startup identity")
	}
}

func TestNativeInitialIdentityPinnedPrefixAndSeparateAttemptMustMatch(t *testing.T) {
	first, _ := initialIdentityVector(t)
	next := identityVectorNext(t, first, "denied")
	obj(next["interfaces"])["state"] = "missing"
	raw := counterVector(t)
	raw["observation"], raw["section"] = first["observation"], first["counters"]
	inventory := initialInventoryVector(t, first)
	if !initialIdentityPrefix(next, first) || !initialIdentitySource(first, inventory, raw) {
		t.Fatal("exact selected prefix/initial sources refused")
	}
	bad := timingClone(t, first)
	obj(obj(obj(bad["history"])["samples"].([]any)[0])["totals"])["sent_bytes"] = "1"
	if initialIdentityPrefix(next, bad) {
		t.Fatal("old selected history forks the later window")
	}
	bad = timingClone(t, first)
	obj(obj(bad["history"])["samples"].([]any)[0])["interface_started"] = "2026-10-08T00:00:07Z"
	if initialIdentitySource(bad, inventory, raw) {
		t.Fatal("retimed interface attempt accepted")
	}
	bad = timingClone(t, inventory)
	obj(bad["observation"])["generation"] = "02000000000000000000000000000000.1"
	if initialIdentitySource(first, bad, raw) {
		t.Fatal("another Core context supplied missing inventory")
	}
}

func TestNativeInitialIdentityPendingStartupStillSelectsExactFirstPublication(t *testing.T) {
	first, _ := initialIdentityVector(t)
	later := identityVectorNext(t, first, "denied")
	obj(later["interfaces"])["state"] = "missing"
	makeSummary := func(v object) object {
		summary, e := decode(examples(t)["summary"])
		if e != nil {
			t.Fatal(e)
		}
		summary["observation"], summary["interfaces"], summary["counters"] = v["observation"], v["interfaces"], v["counters"]
		return summary
	}
	firstSummary, laterSummary := makeSummary(first), makeSummary(later)
	var pendingReads, selectedReads, historyReads atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		var v object
		if r.Method != "GET" {
			w.WriteHeader(500)
			return
		}
		switch r.URL.Path {
		case "/api/v1/status":
			v = object{"version": json.Number("1"), "pending": pendingReads.Add(1) == 1}
		case "/api/v1/observations/current":
			if pendingReads.Load() < 2 {
				w.WriteHeader(503)
				return
			}
			if r.URL.Query().Get("generation") == generation(first) {
				selectedReads.Add(1)
				v = firstSummary
			} else if r.URL.RawQuery == "" {
				v = laterSummary
			} else {
				w.WriteHeader(410)
				return
			}
		case "/api/v1/observations/current/history":
			if r.URL.Query().Get("generation") != generation(first) {
				w.WriteHeader(500)
				return
			}
			historyReads.Add(1)
			v = first
		default:
			w.WriteHeader(500)
			return
		}
		if e := json.NewEncoder(w).Encode(v); e != nil {
			t.Error(e)
		}
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	s := &suite{ctx: ctx, stage: "initial-startup"}
	got, e := s.initialIdentityPublication(newClient(strings.TrimPrefix(server.URL, "http://"), "scoped-secret", false))
	if e != nil || generation(got) != generation(first) || pendingReads.Load() != 2 || selectedReads.Load() != 1 || historyReads.Load() != 1 || s.stage != "initial-startup" {
		t.Fatalf("startup refused or substituted: stage=%s error=%v pending=%d selected=%d history=%d", s.stage, e, pendingReads.Load(), selectedReads.Load(), historyReads.Load())
	}
}
