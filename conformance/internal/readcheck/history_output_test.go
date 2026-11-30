// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import "testing"

func commandFailureExample(t *testing.T, status string) object {
	t.Helper()
	v := faultExample(t)
	obj(v["counters"])["latest_status"] = status
	obj(obj(v["history"])["samples"].([]any)[1])["counter_status"] = status
	return v
}

func TestCommandFailureOracleRequiresDistinctStatusAndBoundedNullGap(t *testing.T) {
	for _, status := range []string{"limit-exceeded", "native-error"} {
		t.Run(status, func(t *testing.T) {
			if !boundedCounterCommandFailure(commandFailureExample(t, status), status) {
				t.Fatal("honest bounded command failure refused")
			}
			for _, tc := range []struct {
				start string
				want  bool
			}{{"2026-10-08T00:00:04Z", true}, {"2026-10-08T00:00:03.999999999Z", false}} {
				v := commandFailureExample(t, status)
				obj(v["counters"])["attempt_started"] = tc.start
				obj(obj(v["history"])["samples"].([]any)[1])["counter_started"] = tc.start
				if !failedHistoryPoint(v, status) || boundedCounterCommandFailure(v, status) != tc.want {
					t.Fatal("exact six-second boundary", tc.start)
				}
			}
			for name, mutate := range map[string]func(object){
				"timeout substituted":  func(v object) { obj(v["counters"])["latest_status"] = "timeout" },
				"ready history prefix": func(v object) { obj(obj(v["history"])["samples"].([]any)[1])["counter_status"] = "ready" },
				"accepted valid prefix": func(v object) {
					obj(obj(v["history"])["samples"].([]any)[1])["totals"] = object{"received_bytes": "1", "sent_bytes": "1"}
				},
				"fabricated slope": func(v object) {
					obj(obj(v["history"])["samples"].([]any)[1])["delta"] = object{"received_bytes": "0", "sent_bytes": "0", "elapsed_ns": "1"}
				},
				"unbounded duration": func(v object) {
					obj(v["counters"])["attempt_started"] = "2026-10-07T00:00:00Z"
					obj(obj(v["history"])["samples"].([]any)[1])["counter_started"] = "2026-10-07T00:00:00Z"
				},
			} {
				t.Run(name, func(t *testing.T) {
					v := commandFailureExample(t, status)
					mutate(v)
					if boundedCounterCommandFailure(v, status) {
						t.Fatal("contradictory command failure accepted")
					}
				})
			}
			for _, wrong := range []string{"timeout", "malformed-output", "ready", "permission-denied", ""} {
				if boundedCounterCommandFailure(commandFailureExample(t, status), wrong) {
					t.Fatal("wrong failure class accepted", wrong)
				}
			}
		})
	}
}
