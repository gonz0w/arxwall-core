// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"encoding/json"
	"testing"
	"time"
)

func flagsVectorNext(t *testing.T, before object, flags int, gap bool) object {
	t.Helper()
	mode := "continuous"
	if gap {
		mode = "baseline"
	}
	v := identityVectorNext(t, before, mode)
	points := obj(v["history"])["samples"].([]any)
	p := obj(points[len(points)-1])
	if flags == 32845 {
		obj(p["identity"])["flags"] = json.Number("32845")
	} else {
		obj(p["identity"])["flags"] = json.Number("32841")
	}
	if gap {
		p["continuity"] = "identity-changed"
	}
	return timingClone(t, v)
}
func TestNativeFlagsExactTransitionAndRestorationKeepTotalsWithoutSlope(t *testing.T) {
	before := flagsVectorBase(t)
	changed := flagsVectorNext(t, before, 32845, true)
	continuous := flagsVectorNext(t, changed, 32845, false)
	restored := flagsVectorNext(t, continuous, 32841, true)
	if !flagsHistoryGap(before, changed, 32841, 32845) || !flagsHistoryContinuous(changed, continuous, 32845) || !flagsHistoryGap(continuous, restored, 32845, 32841) {
		t.Fatal("actual fixed Flags identities, adjacent null-delta transitions and resumption refused")
	}
	if flagsHistoryGap(before, changed, 32841, 32841) || flagsHistoryGap(before, changed, 32845, 32841) || flagsHistoryContinuous(changed, continuous, 32841) {
		t.Fatal("unchanged, reversed or borrowed Flags accepted")
	}
}
func TestNativeFlagsTransitionRejectsFabricatedCluesRatesResetsAndTiming(t *testing.T) {
	before := flagsVectorBase(t)
	changed := flagsVectorNext(t, before, 32845, true)
	for name, mutate := range map[string]func(object){
		"borrowed flags":         func(p object) { obj(p["identity"])["flags"] = json.Number("32841") },
		"different index":        func(p object) { obj(p["identity"])["index"] = json.Number("2") },
		"different mtu":          func(p object) { obj(p["identity"])["mtu"] = json.Number("1500") },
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
			if flagsHistoryGap(before, v, 32841, 32845) {
				t.Fatal("dishonest Flags transition accepted")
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
	decreased := flagsVectorNext(t, old, 32845, true)
	points = obj(decreased["history"])["samples"].([]any)
	obj(obj(points[len(points)-1])["totals"])["sent_bytes"] = "9"
	if flagsHistoryGap(old, decreased, 32841, 32845) {
		t.Fatal("native reset silently accepted as this monotonic profile")
	}
}
func TestNativeFlagsTransitionRequiresExactFirstPublicationAndPrefix(t *testing.T) {
	before := flagsVectorBase(t)
	changed := flagsVectorNext(t, before, 32845, true)
	later := flagsVectorNext(t, changed, 32845, false)
	if flagsHistoryGap(before, later, 32841, 32845) {
		t.Fatal("later continuous publication hid the first transition")
	}
	v := timingClone(t, changed)
	obj(obj(obj(v["history"])["samples"].([]any)[0])["totals"])["sent_bytes"] = "7"
	if flagsHistoryGap(before, v, 32841, 32845) {
		t.Fatal("prior native prefix rewritten")
	}
	v = timingClone(t, changed)
	id := nextHistoryGeneration(generation(v))
	obj(v["observation"])["generation"] = id
	points := obj(v["history"])["samples"].([]any)
	obj(points[len(points)-1])["generation"] = id
	if flagsHistoryGap(before, v, 32841, 32845) {
		t.Fatal("skipped exact first sequence accepted")
	}
}
func TestNativeFlagsResumptionChecksEveryAdjacentSourceDifference(t *testing.T) {
	before := flagsVectorBase(t)
	changed := flagsVectorNext(t, before, 32845, true)
	first := flagsVectorNext(t, changed, 32845, false)
	last := flagsVectorNext(t, first, 32845, false)
	if !flagsHistoryContinuous(changed, last, 32845) {
		t.Fatal("all continuous same-Flags pairs refused")
	}
	for name, mutate := range map[string]func(object){
		"intermediate slope":    func(p object) { obj(p["delta"])["sent_bytes"] = "1" },
		"intermediate gap":      func(p object) { p["continuity"], p["delta"] = "baseline", nil },
		"intermediate identity": func(p object) { obj(p["identity"])["flags"] = json.Number("32841") },
		"intermediate interval": func(p object) { obj(p["delta"])["elapsed_ns"] = "999999999" },
	} {
		t.Run(name, func(t *testing.T) {
			v := timingClone(t, last)
			points := obj(v["history"])["samples"].([]any)
			mutate(obj(points[len(points)-2]))
			if flagsHistoryContinuous(changed, v, 32845) {
				t.Fatal("dishonest intermediate point hidden behind valid latest point")
			}
		})
	}
}

func flagsVectorBase(t *testing.T) object {
	t.Helper()
	v, _ := sourcePair(t)
	for _, p := range obj(v["history"])["samples"].([]any) {
		obj(obj(p)["identity"])["flags"] = json.Number("32841")
	}
	return timingClone(t, v)
}
func TestNativeFlagsOracleRequiresExactUnsignedShortCanonicalFrame(t *testing.T) {
	for _, n := range []string{"0", "32841", "32845", "65535"} {
		for _, x := range []string{"0", "512", "65535"} {
			if _, ok := nativeFlags([]byte("ARXWALL-FLAGS-2\n" + n + "\n" + x + "\n")); !ok {
				t.Fatal("valid common/extended unsigned frame refused")
			}
		}
	}
	for _, n := range []string{"", "-32695", "+32841", "032841", " 32841", "65536", "32841\x00", "32841\r"} {
		for _, frame := range []string{"ARXWALL-FLAGS-2\n" + n + "\n512\n", "ARXWALL-FLAGS-2\n32841\n" + n + "\n"} {
			if _, ok := nativeFlags([]byte(frame)); ok {
				t.Fatal("noncanonical common/extended field admitted")
			}
		}
	}
	for _, frame := range []string{"", "ARXWALL-FLAGS-1\n32841\n", "ARXWALL-FLAGS-2\n32841\n512", "ARXWALL-FLAGS-2\n32841\n512\n\n", "ARXWALL-FLAGS-2\n32841\n512\nARXWALL-FLAGS-2\n32841\n512\n"} {
		if _, ok := nativeFlags([]byte(frame)); ok {
			t.Fatal("old/truncated/duplicate frame admitted")
		}
	}
	if _, ok := nativeFlags(make([]byte, 129)); ok {
		t.Fatal("unbounded flags admitted")
	}
	before := flagsVectorBase(t)
	// Model nonzero extended native flags without discarding or guessing the
	// upper public bits. All previously retained samples keep the same extension.
	for _, p := range obj(before["history"])["samples"].([]any) {
		obj(obj(p)["identity"])["flags"] = json.Number("33587273")
	}
	changed := flagsVectorNext(t, before, 32845, true)
	points := obj(changed["history"])["samples"].([]any)
	obj(obj(points[len(points)-1])["identity"])["flags"] = json.Number("33587277")
	native, ok := nativeFlags([]byte("ARXWALL-FLAGS-2\n32845\n512\n"))
	if !ok || native != 33587277 || !flagsKernelIdentity(changed, native, 32845) || !flagsHistoryGap(before, changed, 32841, 32845) {
		t.Fatal("full native/public common-plus-extended flags refused")
	}
	for _, wrong := range []int{32845, 33587273, 50364493, -1} {
		if flagsKernelIdentity(changed, wrong, 32845) {
			t.Fatal("masked/borrowed/substituted native extension accepted")
		}
	}
	obj(obj(points[len(points)-1])["identity"])["flags"] = json.Number("50364493")
	if flagsHistoryGap(before, changed, 32841, 32845) {
		t.Fatal("changed extended flags hidden by DEBUG-only change")
	}
}
