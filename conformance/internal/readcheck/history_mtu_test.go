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

func mtuVectorNext(t *testing.T, before object, mtu int, gap bool) object {
	t.Helper()
	mode := "continuous"
	if gap {
		mode = "baseline"
	}
	v := identityVectorNext(t, before, mode)
	points := obj(v["history"])["samples"].([]any)
	p := obj(points[len(points)-1])
	if mtu == 16384 {
		obj(p["identity"])["mtu"] = json.Number("16384")
	} else {
		obj(p["identity"])["mtu"] = json.Number("32768")
	}
	if gap {
		p["continuity"] = "identity-changed"
	}
	return timingClone(t, v)
}
func TestNativeMTUExactTransitionAndRestorationKeepTotalsWithoutSlope(t *testing.T) {
	before, _ := sourcePair(t)
	changed := mtuVectorNext(t, before, 16384, true)
	continuous := mtuVectorNext(t, changed, 16384, false)
	restored := mtuVectorNext(t, continuous, 32768, true)
	if !mtuHistoryGap(before, changed, 32768, 16384) || !mtuHistoryContinuous(changed, continuous, 16384) || !mtuHistoryGap(continuous, restored, 16384, 32768) {
		t.Fatal("actual fixed MTU identities, adjacent null-delta transitions and resumption refused")
	}
	if mtuHistoryGap(before, changed, 32768, 32768) || mtuHistoryGap(before, changed, 16384, 32768) || mtuHistoryContinuous(changed, continuous, 32768) {
		t.Fatal("unchanged, reversed or borrowed MTU accepted")
	}
}
func TestNativeMTUTransitionRejectsFabricatedCluesRatesResetsAndTiming(t *testing.T) {
	before, _ := sourcePair(t)
	changed := mtuVectorNext(t, before, 16384, true)
	for name, mutate := range map[string]func(object){
		"borrowed mtu":           func(p object) { obj(p["identity"])["mtu"] = json.Number("32768") },
		"different index":        func(p object) { obj(p["identity"])["index"] = json.Number("2") },
		"different flags":        func(p object) { obj(p["identity"])["flags"] = json.Number("0") },
		"different domain":       func(p object) { obj(p["identity"])["routing_domain"] = json.Number("1") },
		"missing identity":       func(p object) { delete(p, "identity") },
		"missing nullable delta": func(p object) { delete(p, "delta") },
		"bridged slope": func(p object) {
			p["delta"] = object{"received_bytes": "0", "sent_bytes": "0", "elapsed_ns": "1000000000"}
		},
		"ordinary baseline hides transition": func(p object) { p["continuity"] = "baseline" },
		"counter reset relabel":              func(p object) { p["continuity"] = "counter-reset" },
		"stale identity":                     func(p object) { p["interface_status"] = "permission-denied" },
		"failed counters":                    func(p object) { p["counter_status"] = "timeout" },
		"lost totals":                        func(p object) { p["totals"] = nil },
		"invented numeric zero":              func(p object) { obj(p["totals"])["sent_bytes"] = json.Number("0") },
		"overlapping read": func(p object) {
			p["counter_started"] = timeValue(p["counter_completed"]).Add(-2 * time.Second).Format(time.RFC3339Nano)
		},
		"delayed read": func(p object) {
			p["counter_completed"] = timeValue(p["counter_completed"]).Add(time.Minute).Format(time.RFC3339Nano)
		},
	} {
		t.Run(name, func(t *testing.T) {
			v := timingClone(t, changed)
			points := obj(v["history"])["samples"].([]any)
			mutate(obj(points[len(points)-1]))
			if mtuHistoryGap(before, v, 32768, 16384) {
				t.Fatal("dishonest MTU transition accepted")
			}
		})
	}
	// A decrease must fail even if the section still says ready and the gap is
	// labelled identity-changed; this profile does not qualify reset precedence.
	old := timingClone(t, before)
	points := obj(old["history"])["samples"].([]any)
	obj(obj(points[len(points)-1])["totals"])["sent_bytes"] = "10"
	obj(obj(points[len(points)-1])["delta"])["sent_bytes"] = "10"
	if _, e := history(old, "lo0", generation(old)); e != nil {
		t.Fatal("reset predecessor must be a valid independent source vector")
	}
	decreased := mtuVectorNext(t, old, 16384, true)
	points = obj(decreased["history"])["samples"].([]any)
	obj(obj(points[len(points)-1])["totals"])["sent_bytes"] = "9"
	if mtuHistoryGap(old, decreased, 32768, 16384) {
		t.Fatal("native reset silently accepted as this monotonic profile")
	}
}
func TestNativeMTUTransitionRequiresExactFirstPublicationAndPrefix(t *testing.T) {
	before, _ := sourcePair(t)
	changed := mtuVectorNext(t, before, 16384, true)
	later := mtuVectorNext(t, changed, 16384, false)
	if mtuHistoryGap(before, later, 32768, 16384) {
		t.Fatal("later continuous publication hid the first transition")
	}
	v := timingClone(t, changed)
	obj(obj(obj(v["history"])["samples"].([]any)[0])["totals"])["sent_bytes"] = "7"
	if mtuHistoryGap(before, v, 32768, 16384) {
		t.Fatal("prior native prefix rewritten")
	}
	v = timingClone(t, changed)
	id := nextHistoryGeneration(generation(v))
	obj(v["observation"])["generation"] = id
	points := obj(v["history"])["samples"].([]any)
	obj(points[len(points)-1])["generation"] = id
	if mtuHistoryGap(before, v, 32768, 16384) {
		t.Fatal("skipped exact first sequence accepted")
	}
}
func TestNativeMTUResumptionChecksEveryAdjacentSourceDifference(t *testing.T) {
	before, _ := sourcePair(t)
	changed := mtuVectorNext(t, before, 16384, true)
	first := mtuVectorNext(t, changed, 16384, false)
	last := mtuVectorNext(t, first, 16384, false)
	if !mtuHistoryContinuous(changed, last, 16384) {
		t.Fatal("all continuous same-MTU pairs refused")
	}
	for name, mutate := range map[string]func(object){
		"intermediate slope":    func(p object) { obj(p["delta"])["sent_bytes"] = "1" },
		"intermediate gap":      func(p object) { p["continuity"], p["delta"] = "baseline", nil },
		"intermediate identity": func(p object) { obj(p["identity"])["mtu"] = json.Number("32768") },
		"intermediate interval": func(p object) { obj(p["delta"])["elapsed_ns"] = "999999999" },
	} {
		t.Run(name, func(t *testing.T) {
			v := timingClone(t, last)
			points := obj(v["history"])["samples"].([]any)
			mutate(obj(points[len(points)-2]))
			if mtuHistoryContinuous(changed, v, 16384) {
				t.Fatal("dishonest intermediate point hidden behind valid latest point")
			}
		})
	}
}
func TestNativeMTUIdentityRequiresIndependentKernelIndexAndMTU(t *testing.T) {
	before, _ := sourcePair(t)
	changed := mtuVectorNext(t, before, 16384, true)
	points, _ := history(changed, "lo0", generation(changed))
	index, _ := integer(obj(points[len(points)-1]["identity"])["index"], 1<<32-1)
	row := kernelCounter{Name: "lo0", Index: index, MTU: 16384}
	if !mtuKernelIdentity(changed, []kernelCounter{row}, 16384) {
		t.Fatal("independent native MTU/index refused")
	}
	for _, rows := range [][]kernelCounter{nil, {row, row}, {{Name: "lo0", Index: index + 1, MTU: 16384}}, {{Name: "lo0", Index: index, MTU: 32768}}, {{Name: "vio0", Index: index, MTU: 16384}}} {
		if mtuKernelIdentity(changed, rows, 16384) {
			t.Fatal("missing, duplicate or substituted native source accepted")
		}
	}
}

func TestNativeBracketRefreshDrainsPeriodicCollectionBeforeSelectingFreshCounters(t *testing.T) {
	base, e := decode(examples(t)["summary"])
	if e != nil {
		t.Fatal(e)
	}
	old := generation(base)
	periodicID := nextHistoryGeneration(old)
	completedID := nextHistoryGeneration(periodicID)
	freshID := nextHistoryGeneration(completedID)
	var reads, refreshes, postReads atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if r.Method == "POST" && r.URL.Path == "/api/v1/refresh" {
			if reads.Load() < 2 || refreshes.Add(1) != 1 {
				w.WriteHeader(500)
				return
			}
			w.WriteHeader(202)
			w.Write([]byte(`{"version":1,"result":"scheduled"}`))
			return
		}
		if r.Method != "GET" || r.URL.Path != "/api/v1/observations/current" || r.URL.RawQuery != "" {
			w.WriteHeader(500)
			return
		}
		v := timingClone(t, base)
		observation := obj(v["observation"])
		if refreshes.Load() == 0 {
			n := reads.Add(1)
			observation["generation"], observation["collecting"] = periodicID, true
			if n > 1 {
				observation["generation"], observation["collecting"] = completedID, false
			}
		} else {
			// Refresh acceptance can precede its actual collection. An idle old
			// current point still cannot count as the requested fresh generation.
			observation["generation"], observation["collecting"] = completedID, false
			if postReads.Add(1) > 1 {
				observation["generation"] = freshID
			}
		}
		if e := json.NewEncoder(w).Encode(v); e != nil {
			t.Error(e)
		}
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	s := &suite{ctx: ctx}
	v, e := s.nextNativeObservation(newClient(strings.TrimPrefix(server.URL, "http://"), "scoped-secret", false), old)
	if e != nil || generation(v) != freshID || reads.Load() != 2 || refreshes.Load() != 1 || postReads.Load() != 2 {
		t.Fatalf("native freshness race: error=%v generation=%s idle reads=%d refreshes=%d post reads=%d", e, generation(v), reads.Load(), refreshes.Load(), postReads.Load())
	}
}
