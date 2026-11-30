// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"encoding/json"
	"strings"
	"testing"
)

func admissionExample(mode int) object {
	requests := []string{"", `{"version":2,"operation":"pf-rules"}`, `{"version":1,"version":1,"operation":"pf-rules"}`, `{"version":1,"operation":"pf-rules"}x`, strings.Repeat("x", 129), `{"version":1,"operation":"pf-rules"}`, `{"version":1,"operation":"pf-rules"}`, `{"version":1,"operation":"pf-rules"}`}
	rights := 0
	if mode == 6 {
		rights = 1
	}
	if mode == 7 {
		rights = 125
	}
	return object{"version": 1, "kind": "independent-rule-admission-failure-probe", "profile": "openbsd-7.9-amd64", "mode": mode, "sent_bytes": len(requests[mode-1]), "sent_rights": rights, "write_eof": mode != 8, "received_bytes": 0, "received_rights": 0, "eof": true, "reset": false, "identity_verified": true, "peer_root_verified": true, "bounded": true, "descriptors_restored": true}
}
func TestRuleAdmissionProbeRejectsIncompleteContradictoryOrPrivateClaims(t *testing.T) {
	for mode := 1; mode <= 8; mode++ {
		v := admissionExample(mode)
		data, _ := json.Marshal(v)
		if !validRuleAdmissionProbe(data, mode) {
			t.Fatalf("profile %d refused", mode)
		}
		for k := range v {
			bad := admissionExample(mode)
			delete(bad, k)
			data, _ = json.Marshal(bad)
			if validRuleAdmissionProbe(data, mode) {
				t.Fatalf("missing %s accepted", k)
			}
		}
		for k, badValue := range (object{"version": true, "kind": "fixture", "profile": "portable", "mode": 0, "sent_bytes": -1, "sent_rights": 129, "write_eof": mode == 8, "received_bytes": 1, "received_rights": 1, "eof": false, "reset": true, "identity_verified": false, "peer_root_verified": false, "bounded": false, "descriptors_restored": false, "pid": 42}) {
			bad := admissionExample(mode)
			bad[k] = badValue
			data, _ = json.Marshal(bad)
			if validRuleAdmissionProbe(data, mode) {
				t.Fatalf("contradiction %s accepted", k)
			}
		}
		data, _ = json.Marshal(v)
		duplicate := strings.Replace(string(data), `"version":1`, `"version":2,"version":1`, 1)
		if validRuleAdmissionProbe([]byte(duplicate), mode) || validRuleAdmissionProbe(append(data, data...), mode) || validRuleAdmissionProbe(data, 0) || validRuleAdmissionProbe(data, 9) {
			t.Fatal("ambiguous or unbounded probe accepted")
		}
	}
}
func TestRuleAdmissionArchiveProfilesStayFixedAndDistinct(t *testing.T) {
	seen := map[string]bool{}
	for mode := 1; mode <= 14; mode++ {
		path := ruleArchivePath(mode)
		if path == "" || seen[path] {
			t.Fatal("missing or aliased original marker")
		}
		seen[path] = true
	}
	for _, mode := range []int{-1, 0, 15, 1000} {
		if ruleArchivePath(mode) != "" {
			t.Fatal("caller-selected archive accepted")
		}
	}
}

func TestRuleAdmissionResetIsExplicitAndLimitedToDeliveredPressureProfile(t *testing.T) {
	for mode := 1; mode <= 8; mode++ {
		v := admissionExample(mode)
		v["eof"] = false
		v["reset"] = true
		data, _ := json.Marshal(v)
		if validRuleAdmissionProbe(data, mode) != (mode == 7) {
			t.Fatal("reset boundary")
		}
		v["eof"] = true
		data, _ = json.Marshal(v)
		if validRuleAdmissionProbe(data, mode) {
			t.Fatal("contradictory closure accepted")
		}
		v["eof"] = false
		v["reset"] = false
		data, _ = json.Marshal(v)
		if validRuleAdmissionProbe(data, mode) {
			t.Fatal("unresolved closure accepted")
		}
	}
}
