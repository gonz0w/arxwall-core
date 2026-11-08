// SPDX-License-Identifier: BSD-3-Clause
package backend

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
)

type checkVector struct {
	Name, Target string
	Status       int
	Response     json.RawMessage
}

func checkVectors(t testing.TB) []checkVector {
	t.Helper()
	data, err := os.ReadFile("../../testdata/service-checks-v1-examples.json")
	var v struct{ Fixtures []checkVector }
	if err != nil || json.Unmarshal(data, &v) != nil || len(v.Fixtures) != 18 {
		t.Fatal("public check vectors")
	}
	return v.Fixtures
}

func TestServiceChecksPublicVectors(t *testing.T) {
	for _, v := range checkVectors(t) {
		t.Run(v.Name, func(t *testing.T) {
			u, _ := url.Parse(v.Target)
			q, err := ServicesQuery(u.RawQuery)
			if v.Status == 400 {
				if err == nil && !u.ForceQuery {
					t.Fatal("invalid browser selector accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var original Document
			_ = json.Unmarshal(v.Response, &original)
			if v.Status == 200 {
				q.Set("generation", original.Observation.Generation)
			}
			calls := 0
			c, _, _ := clientFixture(t, func(w http.ResponseWriter, r *http.Request) {
				calls++
				if r.URL.Path != "/api/v1/observations/current/service-checks" || r.URL.Query().Encode() != q.Encode() {
					t.Error("wrong public selection")
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(v.Status)
				_, _ = w.Write(v.Response)
			})
			d, err := c.Read(t.Context(), "service-checks", q)
			if v.Status == 200 {
				if err != nil || len(d.Checks) != 1 {
					t.Fatal("valid vector refused", err)
				}
				q.Set("generation", strings.Repeat("b", 32)+".1")
				if _, err = c.Read(t.Context(), "service-checks", q); !errors.Is(err, ErrResponse) {
					t.Fatal("generation mismatch accepted")
				}
				if calls != 2 {
					t.Fatal("fallback read")
				}
			} else {
				var f Failure
				if !errors.As(err, &f) || f.Status != v.Status || f.Code != original.Error.Code || calls != 1 {
					t.Fatal("HTTP failure changed", err)
				}
			}
			before := calls
			for _, raw := range []string{"name=ntpd", "probe=synchronized", "target=example.invalid", "limit=1", "cursor=x", "generation=x", "generation=0123456789abcdef0123456789abcdef.1&generation=0123456789abcdef0123456789abcdef.1"} {
				bad, _ := url.ParseQuery(raw)
				if _, err := c.Read(t.Context(), "service-checks", bad); !errors.Is(err, ErrQuery) {
					t.Fatal("selector reached backend")
				}
			}
			if calls != before {
				t.Fatal("invalid selector made read")
			}
		})
	}
}

func TestServiceChecksMalformedAndFuture(t *testing.T) {
	seed := checkVectors(t)[0].Response
	mutations := map[string]func(map[string]any){
		"scope":            func(v map[string]any) { v["scope"] = "host-process-names" },
		"absent":           func(v map[string]any) { delete(v, "checks") },
		"null":             func(v map[string]any) { v["checks"] = nil },
		"empty":            func(v map[string]any) { v["checks"] = []any{} },
		"duplicate":        func(v map[string]any) { v["checks"] = append(v["checks"].([]any), v["checks"].([]any)[0]) },
		"count":            func(v map[string]any) { v["section"].(map[string]any)["count"] = 0 },
		"missing":          func(v map[string]any) { v["section"].(map[string]any)["state"] = "missing" },
		"facts-null":       func(v map[string]any) { v["section"].(map[string]any)["facts_completed"] = nil },
		"facts-reversed":   func(v map[string]any) { v["section"].(map[string]any)["facts_completed"] = "2026-10-14T00:00:00Z" },
		"attempt-reversed": func(v map[string]any) { v["section"].(map[string]any)["attempt_completed"] = "2026-10-14T00:00:00Z" },
		"ready-old":        func(v map[string]any) { v["observation"].(map[string]any)["as_of"] = "2026-10-15T00:01:00Z" },
		"ready-failed":     func(v map[string]any) { v["section"].(map[string]any)["latest_status"] = "timeout" },
		"id":               func(v map[string]any) { v["checks"].([]any)[0].(map[string]any)["id"] = "other" },
		"service":          func(v map[string]any) { v["checks"].([]any)[0].(map[string]any)["service"] = "sshd" },
	}
	for _, value := range []any{nil, "", strings.Repeat("x", 65), 0, true, "unknown"} {
		mutations[fmtValue(value)] = func(v map[string]any) { v["checks"].([]any)[0].(map[string]any)["result"] = value }
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			var v map[string]any
			_ = json.Unmarshal(seed, &v)
			mutate(v)
			data, _ := json.Marshal(v)
			var d Document
			if json.Unmarshal(data, &d) == nil && validDocument(d, "service-checks") {
				t.Fatal("contradictory report accepted")
			}
		})
	}
	for _, field := range []string{"state", "latest_status", "result"} {
		var v map[string]any
		_ = json.Unmarshal(seed, &v)
		if field == "result" {
			v["checks"].([]any)[0].(map[string]any)[field] = "<future>"
		} else {
			v["section"].(map[string]any)[field] = "<future>"
		}
		data, _ := json.Marshal(v)
		var d Document
		_ = json.Unmarshal(data, &d)
		if !validDocument(d, "service-checks") || ServiceCheckLabel(d) != "Unknown" {
			t.Fatal("future value inferred success", field)
		}
	}
	var d Document
	_ = json.Unmarshal(seed, &d)
	d.Section.State = "stale"
	d.Observation.AsOf = d.Observation.Started.Add(-1)
	if !validDocument(d, "service-checks") || ServiceCheckLabel(d) != "Stale · Reported synchronized" {
		t.Fatal("backward read time lost stale report")
	}
}

func FuzzServiceCheckDocument(f *testing.F) {
	for _, v := range checkVectors(f) {
		f.Add([]byte(v.Response))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 2<<20 {
			return
		}
		var d Document
		if json.Unmarshal(data, &d) != nil || !validDocument(d, "service-checks") {
			return
		}
		if len(d.Checks) != 1 || d.Checks[0].ID != "ntpd.clock-synchronized" {
			t.Fatal("accepted descriptor lost")
		}
		if d.Section.Count == nil && ServiceCheckLabel(d) != "Unknown" {
			t.Fatal("missing became known")
		}
	})
}
