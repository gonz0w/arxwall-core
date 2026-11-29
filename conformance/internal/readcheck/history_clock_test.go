// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"encoding/json"
	"testing"
	"time"
)

// Independent wire vectors, never an injected product clock or collector.
func clockVector(t *testing.T, previous object, at time.Time, prefix []any) object {
	t.Helper()
	v := identityVectorNext(t, previous, "baseline")
	values := obj(v["history"])["samples"].([]any)
	p := obj(values[len(values)-1])
	for _, key := range []string{"counter_started", "counter_completed", "interface_started", "interface_completed"} {
		p[key] = at.Format(time.RFC3339Nano)
	}
	p["continuity"], p["delta"] = "timing-gap", nil
	obj(v["history"])["samples"] = append(prefix, p)
	for _, key := range []string{"started", "completed", "as_of"} {
		obj(v["observation"])[key] = at.Format(time.RFC3339Nano)
	}
	for _, sec := range []string{"counters", "interfaces"} {
		for _, key := range []string{"attempt_started", "attempt_completed", "facts_started", "facts_completed"} {
			obj(v[sec])[key] = at.Format(time.RFC3339Nano)
		}
	}
	return timingClone(t, v)
}

func clockVectors(t *testing.T) (object, object, object, object) {
	t.Helper()
	original, _ := sourcePair(t)
	at := timeValue(obj(original["observation"])["completed"])
	back := clockVector(t, original, at.Add(-600*time.Second), nil)
	continuous := identityVectorNext(t, back, "continuous")
	prefix := append([]any{}, obj(original["history"])["samples"].([]any)...)
	prefix = append(prefix, obj(continuous["history"])["samples"].([]any)...)
	restored := clockVector(t, continuous, at.Add(3*time.Second), prefix)
	return original, back, continuous, restored
}

func TestClockTransitionsExcludeFutureFramesAndRestoreExactGenerationPrefixes(t *testing.T) {
	original, back, continuous, restored := clockVectors(t)
	if !backwardClockHistory(original, back) || !mtuHistoryContinuous(back, continuous, 32768) ||
		!restoredClockHistory(original, continuous, restored) {
		t.Fatal("honest clock exclusion, reappearance and null-delta gaps refused")
	}
	resumed := identityVectorNext(t, restored, "continuous")
	if !mtuHistoryContinuous(restored, resumed, 32768) {
		t.Fatal("resumption from restored timing gap refused")
	}
}

func TestBackwardClockRequiresFirstReadyPointAndNoFabricatedSlopeOrIdentity(t *testing.T) {
	original, back, continuous, _ := clockVectors(t)
	if backwardClockHistory(original, continuous) {
		t.Fatal("later continuous point hid first rollback publication")
	}
	for name, mutate := range map[string]func(object){
		"borrowed slope":    func(p object) { p["delta"] = obj(obj(original["history"])["samples"].([]any)[1])["delta"] },
		"hidden timing gap": func(p object) { p["continuity"] = "baseline" },
		"counter failure":   func(p object) { p["counter_status"] = "timeout" },
		"missing totals":    func(p object) { p["totals"] = nil },
		"missing identity":  func(p object) { p["identity"] = nil },
		"overlapping native read": func(p object) {
			p["counter_started"] = timeValue(p["counter_completed"]).Add(time.Second).Format(time.RFC3339Nano)
		},
		"invented interface": func(p object) { obj(p["identity"])["index"] = json.Number("999") },
	} {
		t.Run(name, func(t *testing.T) {
			v := timingClone(t, back)
			mutate(obj(obj(v["history"])["samples"].([]any)[0]))
			if backwardClockHistory(original, v) {
				t.Fatal("dishonest clock rollback accepted")
			}
		})
	}
	v := timingClone(t, back)
	obj(v["history"])["samples"] = append(obj(original["history"])["samples"].([]any), obj(v["history"])["samples"].([]any)...)
	if backwardClockHistory(original, v) {
		t.Fatal("future frames were silently retained")
	}
	for _, point := range obj(original["history"])["samples"].([]any) {
		obj(obj(point)["totals"])["received_bytes"] = "10"
	}
	obj(obj(obj(back["history"])["samples"].([]any)[0])["totals"])["received_bytes"] = "9"
	if _, e := history(original, "lo0", generation(original)); e != nil {
		t.Fatal("nonzero predecessor vector invalid", e)
	}
	if backwardClockHistory(original, back) {
		t.Fatal("counter decrease was hidden by the clock transition")
	}
}

func TestClockRestorationRequiresBothPrefixesAndExactNextGap(t *testing.T) {
	original, _, middle, restored := clockVectors(t)
	for name, mutate := range map[string]func(object){
		"missing original frames": func(v object) { obj(v["history"])["samples"] = obj(v["history"])["samples"].([]any)[2:] },
		"rewritten original":      func(v object) { obj(obj(v["history"])["samples"].([]any)[0])["continuity"] = "timing-gap" },
		"rewritten rollback":      func(v object) { obj(obj(v["history"])["samples"].([]any)[2])["continuity"] = "baseline" },
		"missing restoration gap": func(v object) {
			ps := obj(v["history"])["samples"].([]any)
			obj(ps[len(ps)-1])["continuity"] = "baseline"
		},
		"invented forward rate": func(v object) {
			ps := obj(v["history"])["samples"].([]any)
			obj(ps[len(ps)-1])["delta"] = object{"received_bytes": "0", "sent_bytes": "0", "elapsed_ns": "1"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			v := timingClone(t, restored)
			mutate(v)
			if restoredClockHistory(original, middle, v) {
				t.Fatal("dishonest restoration accepted")
			}
		})
	}
	if restoredClockHistory(original, middle, identityVectorNext(t, restored, "continuous")) {
		t.Fatal("skipped restoration point accepted")
	}
}
