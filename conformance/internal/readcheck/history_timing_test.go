// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func timingClone(t *testing.T, v object) object {
	t.Helper()
	data, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	x, e := decode(data)
	if e != nil {
		t.Fatal(e)
	}
	return x
}
func timingPair(t *testing.T) (object, object) {
	t.Helper()
	after := historyExample(t, "timing-gap")
	obj(after["history"])["interface"] = "lo0"
	before := timingClone(t, after)
	values := obj(before["history"])["samples"].([]any)
	obj(before["history"])["samples"] = values[:1]
	p := obj(values[0])
	ob := obj(before["observation"])
	ob["generation"] = p["generation"]
	for _, key := range []string{"started", "completed", "as_of"} {
		ob[key] = p["counter_completed"]
	}
	for _, name := range []string{"counters", "interfaces"} {
		sec := obj(before[name])
		for _, key := range []string{"attempt_started", "attempt_completed", "facts_started", "facts_completed"} {
			sec[key] = p["counter_completed"]
		}
	}
	return before, after
}
func TestDelayedNativeHistoryGapRequiresExactPredecessorAndHonestFacts(t *testing.T) {
	before, after := timingPair(t)
	if !delayedHistoryGap(before, after) {
		t.Fatal("native-ready public timing vector refused")
	}
	for name, mutate := range map[string]func(object){
		"bridged delta": func(v object) {
			obj(obj(v["history"])["samples"].([]any)[1])["delta"] = object{"received_bytes": "0", "sent_bytes": "0", "elapsed_ns": "31000000000"}
		},
		"counter failure": func(v object) {
			p := obj(obj(v["history"])["samples"].([]any)[1])
			p["counter_status"], p["totals"] = "timeout", nil
		},
		"lost identity": func(v object) { obj(obj(v["history"])["samples"].([]any)[1])["identity"] = nil },
		"identity change": func(v object) {
			obj(obj(obj(v["history"])["samples"].([]any)[1])["identity"])["index"] = json.Number("2")
		},
		"changed prefix": func(v object) { obj(obj(obj(v["history"])["samples"].([]any)[0])["totals"])["sent_bytes"] = "1" },
		"wrong context":  func(v object) { obj(v["observation"])["generation"] = "02000000000000000000000000000000.2" },
		"skipped generation": func(v object) {
			id := "01000000000000000000000000000000.3"
			obj(v["observation"])["generation"] = id
			obj(obj(v["history"])["samples"].([]any)[1])["generation"] = id
		},
		"missing new point":      func(v object) { obj(v["history"])["samples"] = obj(v["history"])["samples"].([]any)[:1] },
		"missing nullable delta": func(v object) { delete(obj(obj(v["history"])["samples"].([]any)[1]), "delta") },
		"numeric total": func(v object) {
			obj(obj(obj(v["history"])["samples"].([]any)[1])["totals"])["sent_bytes"] = json.Number("0")
		},
		"overlapping interval": func(v object) {
			obj(obj(v["history"])["samples"].([]any)[1])["counter_started"] = "2026-10-07T23:59:59Z"
		},
		"reset relabel": func(v object) { obj(obj(v["history"])["samples"].([]any)[1])["continuity"] = "counter-reset" },
	} {
		t.Run(name, func(t *testing.T) {
			before, after := timingPair(t)
			mutate(after)
			if delayedHistoryGap(before, after) {
				t.Fatal("contradictory timing gap accepted")
			}
		})
	}
	// The predecessor is not zero in this variant: a decrease must not be
	// mistaken for a delayed ready sample, even beyond floating-point precision.
	before, after = timingPair(t)
	obj(obj(obj(before["history"])["samples"].([]any)[0])["totals"])["sent_bytes"] = "9007199254740993"
	obj(obj(obj(after["history"])["samples"].([]any)[0])["totals"])["sent_bytes"] = "9007199254740993"
	obj(obj(obj(after["history"])["samples"].([]any)[1])["totals"])["sent_bytes"] = "9007199254740992"
	if delayedHistoryGap(before, after) {
		t.Fatal("native decrease accepted as timing-only gap")
	}
}
func TestDelayedNativeHistoryGapThirtySecondBoundaryAndGenuineZero(t *testing.T) {
	for _, tc := range []struct {
		end  string
		want bool
	}{{"2026-10-08T00:00:30Z", false}, {"2026-10-08T00:00:30.000000001Z", true}} {
		before, after := timingPair(t)
		p := obj(obj(after["history"])["samples"].([]any)[1])
		p["counter_started"], p["counter_completed"] = tc.end, tc.end
		obj(after["observation"])["started"], obj(after["observation"])["completed"], obj(after["observation"])["as_of"] = tc.end, tc.end, tc.end
		for _, key := range []string{"attempt_started", "attempt_completed", "facts_started", "facts_completed"} {
			obj(after["counters"])[key] = tc.end
		}
		p["totals"] = object{"received_bytes": "0", "sent_bytes": "0"}
		if delayedHistoryGap(before, after) != tc.want {
			t.Fatal("gap boundary or genuine zero", tc.end)
		}
	}
}
func timingResumed(t *testing.T, gap object) object {
	t.Helper()
	v := timingClone(t, gap)
	points := obj(v["history"])["samples"].([]any)
	point := obj(timingClone(t, object{"version": json.Number("1"), "point": points[len(points)-1]})["point"])
	point["generation"] = nextHistoryGeneration(generation(gap))
	end := timeValue(point["counter_completed"]).Add(time.Second).Format(time.RFC3339Nano)
	point["counter_started"], point["counter_completed"] = end, end
	point["interface_started"], point["interface_completed"] = end, end
	point["continuity"] = "continuous"
	point["delta"] = object{"received_bytes": "0", "sent_bytes": "0", "elapsed_ns": "1000000000"}
	obj(v["history"])["samples"] = append(points, point)
	obj(v["observation"])["generation"] = point["generation"]
	for _, key := range []string{"started", "completed", "as_of"} {
		obj(v["observation"])[key] = point["counter_completed"]
	}
	return v
}
func TestNativeTimingResumptionRequiresEveryAdjacentDeltaAndUnchangedGap(t *testing.T) {
	_, gap := timingPair(t)
	resumed := timingResumed(t, gap)
	if !resumedTimingHistory(gap, resumed) {
		t.Fatal("eligible native post-gap pair refused")
	}
	newer := timingResumed(t, resumed)
	if !resumedTimingHistory(gap, newer) {
		t.Fatal("multiple eligible periodic/refresh points refused")
	}
	obj(obj(obj(newer["history"])["samples"].([]any)[2])["delta"])["sent_bytes"] = "1"
	if resumedTimingHistory(gap, newer) {
		t.Fatal("invalid first recovery hidden by valid latest pair")
	}
	for name, mutate := range map[string]func(object){
		"gap replaced":        func(v object) { obj(obj(v["history"])["samples"].([]any)[1])["continuity"] = "baseline" },
		"null recovery slope": func(v object) { obj(obj(v["history"])["samples"].([]any)[2])["delta"] = nil },
		"wrong subtraction":   func(v object) { obj(obj(obj(v["history"])["samples"].([]any)[2])["delta"])["sent_bytes"] = "1" },
		"wrong nanoseconds":   func(v object) { obj(obj(obj(v["history"])["samples"].([]any)[2])["delta"])["elapsed_ns"] = "999999999" },
		"skipped next": func(v object) {
			id := "01000000000000000000000000000000.4"
			obj(v["observation"])["generation"] = id
			obj(obj(v["history"])["samples"].([]any)[2])["generation"] = id
		},
	} {
		t.Run(name, func(t *testing.T) {
			v := timingClone(t, resumed)
			mutate(v)
			if resumedTimingHistory(gap, v) {
				t.Fatal("false recovery accepted")
			}
		})
	}
}
func TestOwnedHistoryCoreStateAndChildlessSnapshotRefuseAmbiguity(t *testing.T) {
	for _, state := range []string{"T", "Tc", "Tc/3"} {
		if !ownedHistoryCoreState([]byte("42 32767 32767 32767 32767 "+state+"\n"), 42, true) {
			t.Fatal("known stopped Core refused")
		}
	}
	if !ownedHistoryCoreState([]byte("42 32767 32767 32767 32767 Rc/0\n"), 42, false) {
		t.Fatal("resumed Core refused")
	}
	for _, row := range []string{"", "43 32767 32767 32767 32767 T", "42 0 32767 32767 32767 T", "42 32767 0 32767 32767 T", "42 32767 32767 0 32767 T", "42 32767 32767 32767 0 T", "42 32767 32767 32767 32767 S", "42 32767 32767 32767 32767 Z", "42 32767 32767 32767 32767 Tc/01", "42 32767 32767 32767 32767 Tc/private", "42 32767 32767 32767 32767 T\n42 32767 32767 32767 32767 T", strings.Repeat(" ", 257)} {
		if ownedHistoryCoreState([]byte(row), 42, true) {
			t.Fatal("ambiguous state accepted")
		}
	}
	if !historyCoreChildless([]byte("0\n1\n2\n"), 42) {
		t.Fatal("childless snapshot refused")
	}
	for _, rows := range []string{"", "0\n42\n", "1\n-1", "0 0001", "private", "2147483648", strings.Repeat("1 ", 65537)} {
		if historyCoreChildless([]byte(rows), 42) {
			t.Fatal("unknown or live child accepted")
		}
	}
}
func TestHistoryPauseCancellationAndExactGenerationBoundaries(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e := waitHistoryPause(ctx, time.Hour); !errors.Is(e, context.Canceled) {
		t.Fatal("pause ignored cancellation")
	}
	if waitHistoryPause(context.Background(), time.Millisecond) != nil {
		t.Fatal("elapsed pause refused")
	}
	if nextHistoryGeneration("01000000000000000000000000000000.1") != "01000000000000000000000000000000.2" {
		t.Fatal("wrong next generation")
	}
	for _, id := range []string{"", "bad", "01000000000000000000000000000000.0", "01000000000000000000000000000000.18446744073709551615"} {
		if nextHistoryGeneration(id) != "" {
			t.Fatal("invalid or wrapping generation accepted")
		}
	}
}
