// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import "testing"

func TestNativeCounterRecoveryRequiresFirstBaselineAfterActualDenial(t *testing.T) {
	before, _ := sourcePair(t)
	denied := identityVectorNext(t, before, "baseline")
	ps := obj(denied["history"])["samples"].([]any)
	p := obj(ps[len(ps)-1])
	p["counter_status"], p["continuity"], p["totals"], p["delta"] = "permission-denied", "counter-unavailable", nil, nil
	obj(denied["counters"])["state"], obj(denied["counters"])["latest_status"] = "stale", "permission-denied"
	recovered := identityVectorNext(t, denied, "baseline")
	ps = obj(recovered["history"])["samples"].([]any)
	p = obj(ps[len(ps)-1])
	p["counter_status"], p["totals"] = "ready", obj(obj(before["history"])["samples"].([]any)[0])["totals"]
	obj(recovered["counters"])["state"], obj(recovered["counters"])["latest_status"] = "ready", "ready"
	denied, recovered = timingClone(t, denied), timingClone(t, recovered)
	if !counterRecoveryBaseline(denied, recovered, "permission-denied") {
		t.Fatal("exact first recovery baseline refused")
	}
	later := identityVectorNext(t, recovered, "continuous")
	if counterRecoveryBaseline(denied, later, "permission-denied") || counterRecoveryBaseline(before, recovered, "permission-denied") {
		t.Fatal("drained/skipped first baseline accepted")
	}
	for name, mutate := range map[string]func(object){
		"modified prefix": func(v object) { obj(obj(v["history"])["samples"].([]any)[0])["continuity"] = "identity-changed" },
		"invented slope": func(v object) {
			ps := obj(v["history"])["samples"].([]any)
			obj(ps[len(ps)-1])["delta"] = object{"received_bytes": "0", "sent_bytes": "0", "elapsed_ns": "1000000000"}
		},
		"continuous hides baseline": func(v object) {
			ps := obj(v["history"])["samples"].([]any)
			obj(ps[len(ps)-1])["continuity"] = "continuous"
		},
		"lost totals": func(v object) { ps := obj(v["history"])["samples"].([]any); obj(ps[len(ps)-1])["totals"] = nil },
		"failed identity": func(v object) {
			ps := obj(v["history"])["samples"].([]any)
			obj(ps[len(ps)-1])["interface_status"] = "permission-denied"
		},
	} {
		t.Run(name, func(t *testing.T) {
			v := timingClone(t, recovered)
			mutate(v)
			if counterRecoveryBaseline(denied, v, "permission-denied") {
				t.Fatal("dishonest recovery baseline accepted")
			}
		})
	}
}

func TestNativeCounterRecoveryRequiresExactExpectedCommandFailure(t *testing.T) {
	before, _ := sourcePair(t)
	for _, status := range []string{"permission-denied", "limit-exceeded", "native-error", "timeout"} {
		failed := identityVectorNext(t, before, "baseline")
		points := obj(failed["history"])["samples"].([]any)
		p := obj(points[len(points)-1])
		p["counter_status"], p["continuity"], p["totals"], p["delta"] = status, "counter-unavailable", nil, nil
		obj(failed["counters"])["state"], obj(failed["counters"])["latest_status"] = "stale", status
		recovered := identityVectorNext(t, failed, "baseline")
		points = obj(recovered["history"])["samples"].([]any)
		p = obj(points[len(points)-1])
		p["counter_status"], p["totals"] = "ready", obj(obj(before["history"])["samples"].([]any)[0])["totals"]
		obj(recovered["counters"])["state"], obj(recovered["counters"])["latest_status"] = "ready", "ready"
		failed, recovered = timingClone(t, failed), timingClone(t, recovered)
		if !counterRecoveryBaseline(failed, recovered, status) {
			t.Fatal("exact command failure recovery refused", status)
		}
		for _, wrong := range []string{"permission-denied", "limit-exceeded", "native-error", "timeout", "ready", ""} {
			if wrong != status && counterRecoveryBaseline(failed, recovered, wrong) {
				t.Fatal("wrong predecessor status accepted", status, wrong)
			}
		}
		later := identityVectorNext(t, recovered, "continuous")
		if counterRecoveryBaseline(failed, later, status) {
			t.Fatal("skipped first baseline accepted", status)
		}
	}
}
