// SPDX-License-Identifier: BSD-3-Clause
package backend

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

func serviceVectors(t testing.TB) map[string]json.RawMessage {
	t.Helper()
	data, err := os.ReadFile("../../testdata/services-v1-examples.json")
	var v struct {
		Fixtures []struct {
			Name     string
			Response json.RawMessage
		}
	}
	if err != nil || json.Unmarshal(data, &v) != nil || len(v.Fixtures) != 4 {
		t.Fatal("public service vectors")
	}
	out := map[string]json.RawMessage{}
	for _, row := range v.Fixtures {
		out[row.Name] = row.Response
	}
	return out
}

func TestServicesPublicContractOneReadAndSelection(t *testing.T) {
	for name, data := range serviceVectors(t) {
		t.Run(name, func(t *testing.T) {
			var original Document
			_ = json.Unmarshal(data, &original)
			generation := original.Observation.Generation
			var calls atomic.Int32
			c, _, _ := clientFixture(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path != "/api/v1/observations/current/services" || !Generation(r.URL.Query().Get("generation")) {
					t.Error("public selection")
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(data)
			})
			q := url.Values{"generation": {generation}}
			d, err := c.Read(t.Context(), "services", q)
			if err != nil {
				t.Fatal(err)
			}
			d.DecodeRows("services")
			if name == "missing_after_denial" {
				if d.ServiceRows != nil || d.Section.Count != nil {
					t.Fatal("missing became zero")
				}
			} else if len(d.ServiceRows) != 12 || d.ServiceRows[4].Health != "unknown" {
				t.Fatal("exact rows lost")
			}
			q.Set("generation", strings.Repeat("b", 32)+".1")
			if _, err := c.Read(t.Context(), "services", q); !errors.Is(err, ErrResponse) {
				t.Fatal("generation mismatch accepted")
			}
			before := calls.Load()
			for _, raw := range []string{"name=ntpd", "pid=1", "probe=health", "limit=12", "cursor=x", "generation=x", "generation=" + q.Get("generation") + "&generation=" + q.Get("generation")} {
				q, _ := url.ParseQuery(raw)
				if _, err := c.Read(t.Context(), "services", q); !errors.Is(err, ErrQuery) {
					t.Fatal("selector accepted")
				}
			}
			if calls.Load() != before || before != 2 {
				t.Fatal("extra public read")
			}
		})
	}
}

func TestServicesMalformedFacts(t *testing.T) {
	seed := serviceVectors(t)["mixed_process_states"]
	mutations := map[string]func(map[string]any){
		"scope":        func(v map[string]any) { v["scope"] = "routing-table-zero" },
		"items-absent": func(v map[string]any) { delete(v, "items") },
		"items-null":   func(v map[string]any) { v["items"] = nil },
		"items-empty":  func(v map[string]any) { v["items"] = []any{} },
		"count":        func(v map[string]any) { v["section"].(map[string]any)["count"] = 0 },
		"fact-time":    func(v map[string]any) { v["section"].(map[string]any)["facts_completed"] = nil },
		"time-order":   func(v map[string]any) { v["section"].(map[string]any)["facts_completed"] = "2026-10-09T00:00:00Z" },
		"missing":      func(v map[string]any) { v["section"].(map[string]any)["state"] = "missing" },
		"name":         func(v map[string]any) { v["items"].([]any)[0].(map[string]any)["name"] = "<script>" },
		"presence":     func(v map[string]any) { v["items"].([]any)[0].(map[string]any)["presence"] = "observed" },
		"health":       func(v map[string]any) { v["items"].([]any)[0].(map[string]any)["health"] = "healthy" },
		"enablement":   func(v map[string]any) { v["items"].([]any)[0].(map[string]any)["enabled"] = "yes" },
		"sum": func(v map[string]any) {
			for _, r := range v["items"].([]any) {
				r := r.(map[string]any)
				r["observed_processes"] = 16384
				r["presence"] = "observed"
			}
		},
	}
	for _, field := range []string{"observed_processes", "stopped_processes", "zombie_processes"} {
		for _, bad := range []any{nil, -1, 1.5, "0", 16385, 4294967295} {
			mutations[field+fmtValue(bad)] = func(v map[string]any) { v["items"].([]any)[0].(map[string]any)[field] = bad }
		}
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			var v map[string]any
			_ = json.Unmarshal(seed, &v)
			mutate(v)
			data, _ := json.Marshal(v)
			var d Document
			if json.Unmarshal(data, &d) == nil && validDocument(d, "services") {
				t.Fatal("malformed fact accepted")
			}
		})
	}
	var d Document
	_ = json.Unmarshal(seed, &d)
	d.Section.State = "future-state"
	d.Section.Latest = "<b>future</b>"
	if !validDocument(d, "services") {
		t.Fatal("additive status refused")
	}
}

func TestServicesLiteralQuery(t *testing.T) {
	for _, raw := range []string{"&", "generation%3D=x", "generation=x", "%67eneration=0123456789abcdef0123456789abcdef.1", "generation=0123456789abcdef0123456789abcdef.1&"} {
		if _, err := ServicesQuery(raw); err == nil {
			t.Fatal("query alias accepted")
		}
	}
}

func FuzzServiceDocument(f *testing.F) {
	seed := serviceVectors(f)["mixed_process_states"]
	f.Add([]byte(seed))
	f.Add([]byte(`{"version":1}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 2<<20 {
			return
		}
		var d Document
		if json.Unmarshal(data, &d) != nil || !validDocument(d, "services") {
			return
		}
		d.DecodeRows("services")
		if d.Section.Count != nil && len(d.ServiceRows) != 12 {
			t.Fatal("accepted count lost")
		}
	})
}
