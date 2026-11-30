// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"encoding/json"
	"testing"
)

func serviceFailurePair(t testing.TB, status string) (object, object) {
	t.Helper()
	vectors := serviceVectors(t)
	before, _ := decode(vectors[1])
	after, _ := decode(vectors[2])
	// The published examples deliberately carry different row counts; make
	// this regression's failure retain its predecessor's entire row set.
	after["items"] = before["items"]
	obj(after["section"])["latest_status"] = status
	return after, before
}

func TestServiceFailureMatrixRetainsNativeFactsAndRejectsContradictions(t *testing.T) {
	for _, tc := range serviceFailureCases {
		after, before := serviceFailurePair(t, tc.status)
		if !serviceFailure(after, before, tc.status) {
			t.Fatalf("valid %s failure refused", tc.mode)
		}
	}
	mutations := []func(object, object){
		func(a, _ object) { obj(a["section"])["state"] = "ready" },
		func(a, _ object) { obj(a["section"])["latest_status"] = "limit-exceeded" },
		func(a, _ object) { obj(a["observation"])["collecting"] = true },
		func(a, _ object) { obj(a["observation"])["generation"] = "abcdef0123456789abcdef0123456789.2" },
		func(a, b object) { obj(a["observation"])["generation"] = generation(b) },
		func(a, _ object) { obj(a["section"])["facts_started"] = "2026-10-10T00:00:02Z" },
		func(a, _ object) { obj(a["section"])["facts_completed"] = "2026-10-10T00:00:02Z" },
		func(a, _ object) { obj(a["section"])["count"] = json.Number("11") },
		func(a, _ object) { a["items"] = a["items"].([]any)[:11] },
		func(a, _ object) { a["scope"] = "routing-table-zero" },
		func(a, _ object) { obj(a["section"])["attempt_started"] = "2026-10-10T00:00:12Z" },
		func(a, _ object) { obj(a["section"])["attempt_started"] = "2026-10-10T00:00:00Z" },
		func(a, _ object) { obj(a["section"])["attempt_completed"] = "2026-10-10T00:00:09Z" },
		func(_, b object) { obj(b["section"])["latest_status"] = "native-error" },
	}
	for i, mutate := range mutations {
		after, before := serviceFailurePair(t, "timeout")
		mutate(after, before)
		if serviceFailure(after, before, "timeout") {
			t.Fatalf("contradiction %d accepted", i)
		}
	}
	// Independently change a retained count without aliasing the predecessor.
	after, before := serviceFailurePair(t, "native-error")
	encoded, _ := json.Marshal(after)
	after, _ = decode(encoded)
	row := obj(after["items"].([]any)[6])
	row["observed_processes"] = json.Number("8")
	row["presence"] = "observed"
	if serviceFailure(after, before, "native-error") || serviceFailure(after, before, "ready") {
		t.Fatal("replaced facts or successful status accepted")
	}
}

func TestServiceFailureDeadlineBoundaries(t *testing.T) {
	for _, tc := range []struct {
		end, status string
		accepted    bool
	}{
		{"2026-10-10T00:00:10Z", "native-error", true},
		{"2026-10-10T00:00:12Z", "timeout", true},
		{"2026-10-10T00:00:11.999999999Z", "timeout", false},
		{"2026-10-10T00:00:16Z", "limit-exceeded", true},
		{"2026-10-10T00:00:16.000000001Z", "limit-exceeded", false},
	} {
		after, before := serviceFailurePair(t, tc.status)
		obj(after["section"])["attempt_completed"] = tc.end
		obj(after["observation"])["completed"] = tc.end
		obj(after["observation"])["as_of"] = "2026-10-10T00:00:17Z"
		if serviceFailure(after, before, tc.status) != tc.accepted {
			t.Fatalf("deadline %s/%s", tc.end, tc.status)
		}
	}
}

func TestServiceFixtureLiteralModesOnly(t *testing.T) {
	for _, tc := range serviceFailureCases {
		if serviceFixtureMode(tc.mode) != (tc.mode != "denied") {
			t.Fatalf("fixture mode %s", tc.mode)
		}
	}
	for _, mode := range []string{"", "denied", "native\n", "../ps", "--command", "native;exit", "unknown"} {
		if serviceFixtureMode(mode) {
			t.Fatalf("arbitrary mode accepted: %q", mode)
		}
	}
	if !serviceFixtureMode("native") {
		t.Fatal("normal native mode refused")
	}
}
