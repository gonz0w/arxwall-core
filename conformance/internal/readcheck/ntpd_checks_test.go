// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"encoding/json"
	"testing"
)

func ntpdPair(t *testing.T) (object, object) {
	t.Helper()
	vectors, e := namedVectors()
	if e != nil {
		t.Fatal(e)
	}
	var ready, stale object
	for _, v := range vectors {
		d, _ := decode(v.Response)
		s := obj(d["section"])
		if s["state"] == "ready" && namedResult(d) == "satisfied" {
			ready = d
		}
		if s["state"] == "stale" && s["latest_status"] == "timeout" {
			stale = d
		}
	}
	if ready == nil || stale == nil {
		t.Fatal("required semantic vectors missing")
	}
	// A later attempt gets a new generation while retaining the original facts.
	obj(stale["observation"])["generation"] = "0123456789abcdef0123456789abcdef.9"
	return ready, stale
}
func TestNTPDStaleOracleRejectsRefreshedOrChangedFacts(t *testing.T) {
	a, b := ntpdPair(t)
	if !ntpdStale(a, b, "timeout") {
		t.Fatal("valid retained evidence refused")
	}
	for _, mutate := range []func(object){
		func(v object) { obj(v["section"])["facts_completed"] = obj(v["section"])["attempt_completed"] },
		func(v object) { obj(v["checks"].([]any)[0])["result"] = "unsatisfied" },
		func(v object) { obj(v["section"])["state"] = "ready" },
		func(v object) { obj(v["section"])["latest_status"] = "native-error" },
		func(v object) { obj(v["observation"])["generation"] = generation(a) },
		func(v object) { obj(v["section"])["attempt_started"] = obj(a["section"])["attempt_completed"] },
	} {
		_, v := ntpdPair(t)
		mutate(v)
		if ntpdStale(a, v, "timeout") {
			t.Fatal("invalid stale/replaced evidence qualified")
		}
	}
	// Read-time as_of and aged freshness may change; the selected facts must not.
	data, _ := json.Marshal(a)
	copy, _ := decode(data)
	obj(copy["section"])["state"] = "stale"
	obj(copy["observation"])["as_of"] = "2026-10-15T00:01:00Z"
	if !sameNamedImmutable(a, copy) {
		t.Fatal("read-time aging changed immutable selection")
	}
	obj(copy["section"])["facts_started"] = "2026-10-15T00:00:01Z"
	if sameNamedImmutable(a, copy) {
		t.Fatal("rewritten interval accepted")
	}
}
func TestNTPDRecoveryRequiresNewSuccessfulInterval(t *testing.T) {
	ready, stale := ntpdPair(t)
	// Move a complete successful generation after the failed attempt.
	obj(ready["observation"])["generation"] = "0123456789abcdef0123456789abcdef.10"
	obj(ready["observation"])["as_of"] = "2026-10-15T00:00:21Z"
	s := obj(ready["section"])
	s["attempt_started"] = "2026-10-15T00:00:20Z"
	s["facts_started"] = s["attempt_started"]
	s["attempt_completed"] = "2026-10-15T00:00:20.5Z"
	s["facts_completed"] = s["attempt_completed"]
	if !ntpdRecovered(stale, ready) {
		t.Fatal("fresh recovery refused")
	}
	s["facts_started"] = obj(stale["section"])["facts_started"]
	if ntpdRecovered(stale, ready) {
		t.Fatal("old facts called recovery")
	}
}
func TestNTPDKernelProfileRequiresExactDroppedAuthority(t *testing.T) {
	data := []byte(`{"version":1,"kind":"independent-ntpd-kernel-profile","ids":[32764,32764,32764,32764,32764,32764],"group_count":0,"pledged":true,"promises":["stdio","unix"],"unknown_promises":false,"unveil_active":true,"unveil_locked":true,"live":true}`)
	v, _ := decode(data)
	if !ntpdProfile(v) {
		t.Fatal("valid kernel profile refused")
	}
	for _, field := range []string{"pledged", "unveil_active", "unveil_locked", "live"} {
		v, _ := decode(data)
		v[field] = false
		if ntpdProfile(v) {
			t.Fatal("incomplete confinement", field)
		}
	}
	for i := range 6 {
		v, _ := decode(data)
		v["ids"].([]any)[i] = json.Number("0")
		if ntpdProfile(v) {
			t.Fatal("retained root identity accepted")
		}
	}
	for _, mutate := range []func(object){
		func(v object) { v["group_count"] = json.Number("1") },
		func(v object) { v["promises"] = []any{"stdio", "unix", "exec"} },
		func(v object) { v["unknown_promises"] = true },
	} {
		v, _ := decode(data)
		mutate(v)
		if ntpdProfile(v) {
			t.Fatal("extra authority accepted")
		}
	}
}
func TestNTPDControllerRequiresExplicitOwnedNativeCandidates(t *testing.T) {
	if _, e := RunNTPDComposition(context.Background(), Config{}); e == nil {
		t.Fatal("implicit native execution allowed")
	}
}

func FuzzNTPDEvidenceTransitions(f *testing.F) {
	vectors, _ := namedVectors()
	for _, v := range vectors {
		f.Add([]byte(v.Response))
	}
	f.Add([]byte(`{"ids":[32764,32764,32764,32764,32764,32764]}`))
	f.Add([]byte(`{"version":1,"kind":"ntpd-admission-refusal","profile":"allowed","mode":"rights-125","connected":true,"identity_checked":true,"sent_rights":125,"sent_bytes":8,"early_close":false,"bytes_received":0,"closure":"reset","elapsed_ms":17}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = ntpdRefusal(data, "allowed", "rights-125", 125)
		_ = ntpdPreflight(data)
		v, e := decode(data)
		if e != nil {
			return
		}
		_ = ntpdProfile(v)
		if ntpdStale(v, v, "timeout") || ntpdRecovered(v, v) {
			t.Fatal("one generation qualified a new attempt")
		}
	})
}
