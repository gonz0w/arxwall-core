// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"encoding/json"
	"testing"
)

func serviceVectors(t testing.TB) [][]byte {
	t.Helper()
	data, e := publicFixtures.ReadFile("fixtures/services-v1-examples.json")
	var packet struct {
		Fixtures []struct{ Response json.RawMessage }
	}
	if e != nil || json.Unmarshal(data, &packet) != nil || len(packet.Fixtures) != 4 {
		t.Fatal("public vector packet")
	}
	out := [][]byte{}
	for _, v := range packet.Fixtures {
		out = append(out, v.Response)
	}
	return out
}
func TestServicePublicVectorsAndUnknownHealth(t *testing.T) {
	for _, data := range serviceVectors(t) {
		v, e := decode(data)
		rows, ok := services(v, generation(v))
		if e != nil || !ok {
			t.Fatal("invalid public vector")
		}
		if obj(v["section"])["state"] == "missing" && rows != nil {
			t.Fatal("missing became zero")
		}
	}
}
func TestServiceContractRefusesContradictions(t *testing.T) {
	seed := serviceVectors(t)[1]
	mutations := []func(object){
		func(v object) { v["scope"] = "routing-table-zero" },
		func(v object) { v["items"] = nil },
		func(v object) { obj(v["section"])["count"] = json.Number("11") },
		func(v object) { obj(v["section"])["attempt_completed"] = "2026-10-09T00:00:00Z" },
		func(v object) { obj(v["items"].([]any)[0])["name"] = "sshd" },
		func(v object) { obj(v["items"].([]any)[0])["health"] = "healthy" },
		func(v object) { obj(v["items"].([]any)[0])["enabled"] = true },
		func(v object) { obj(v["items"].([]any)[0])["observed_processes"] = json.Number("1.0") },
		func(v object) { obj(v["items"].([]any)[0])["stopped_processes"] = json.Number("16384") },
		func(v object) { obj(v["items"].([]any)[0])["presence"] = "healthy" },
		func(v object) {
			for _, r := range v["items"].([]any) {
				o := obj(r)
				o["observed_processes"] = json.Number("16384")
				o["presence"] = "observed"
			}
		},
	}
	for i, m := range mutations {
		v, _ := decode(seed)
		m(v)
		if _, ok := services(v, ""); ok {
			t.Fatalf("contradiction %d accepted", i)
		}
	}
	v, _ := decode(seed)
	if _, ok := services(v, "0123456789abcdef0123456789abcdef.999"); ok {
		t.Fatal("generation fallback")
	}
}
func TestServiceRetentionAndIndependentKernelOracle(t *testing.T) {
	data := []byte(`{"version":1,"kind":"independent-kern-proc-counts","items":[`)
	for i, name := range serviceNames {
		if i > 0 {
			data = append(data, ',')
		}
		r := map[string]any{"name": name, "observed": 0, "stopped": 0, "zombie": 0}
		if name == "relayd" {
			r["observed"] = 4
			r["stopped"] = 1
			r["zombie"] = 1
		}
		b, _ := json.Marshal(r)
		data = append(data, b...)
	}
	data = append(data, ']', '}')
	rows, ok := serviceOracle(data)
	if !ok || rows[6] != (serviceCounts{4, 1, 1}) || rows[10] != (serviceCounts{}) {
		t.Fatal("independent counts")
	}
	if _, ok := serviceOracle(append(data, []byte(`{}`)...)); ok {
		t.Fatal("trailing oracle accepted")
	}
	v, _ := decode(serviceVectors(t)[1])
	again, _ := decode(serviceVectors(t)[1])
	if !sameServices(v, again) {
		t.Fatal("immutable compare")
	}
	obj(again["section"])["facts_started"] = "2026-10-09T00:00:00Z"
	if sameServices(v, again) {
		t.Fatal("changed facts accepted")
	}
}
func FuzzServicePublicAndKernelEnvelope(f *testing.F) {
	for _, v := range serviceVectors(f) {
		f.Add(v)
	}
	f.Add([]byte(`{"version":1,"kind":"independent-kern-proc-counts","items":null}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if v, e := decode(data); e == nil {
			rows, ok := services(v, "")
			if ok && rows != nil && len(rows) != 12 {
				t.Fatal("partial rows")
			}
		}
		rows, ok := serviceOracle(data)
		if ok && len(rows) != 12 {
			t.Fatal("partial kernel oracle")
		}
	})
}

func TestServiceControllerRefusesImplicitOrPortableCandidates(t *testing.T) {
	if _, e := RunServices(context.Background(), ServiceConfig{}); e == nil {
		t.Fatal("implicit controller accepted")
	}
}

func TestServiceEvidenceContainsOnlyPublicAggregateCounts(t *testing.T) {
	data, e := json.Marshal(ServiceCountEvidence{"relayd", serviceCounts{4, 1, 1}})
	if e != nil || string(data) != `{"name":"relayd","observed_processes":4,"stopped_processes":1,"zombie_processes":1}` {
		t.Fatal("incorrect aggregate evidence shape")
	}
}
