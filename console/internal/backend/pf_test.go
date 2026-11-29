// SPDX-License-Identifier: BSD-3-Clause
package backend

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

func pfVectors(t *testing.T) map[string]json.RawMessage {
	t.Helper()
	data, err := os.ReadFile("../../testdata/pf-v1-examples.json")
	var packet struct {
		Fixtures []struct {
			Name     string
			Response json.RawMessage
		}
	}
	if err != nil || json.Unmarshal(data, &packet) != nil || len(packet.Fixtures) != 4 {
		t.Fatal("public PF vectors")
	}
	v := map[string]json.RawMessage{}
	for _, f := range packet.Fixtures {
		v[f.Name] = f.Response
	}
	return v
}

func TestPublishedPFTransportAndSummary(t *testing.T) {
	for name, data := range pfVectors(t) {
		t.Run(name, func(t *testing.T) {
			var expected Document
			_ = json.Unmarshal(data, &expected)
			var calls atomic.Int32
			c, _, _ := clientFixture(t, func(w http.ResponseWriter, r *http.Request) {
				first := calls.Add(1) == 1
				if r.Method != "GET" || r.URL.Path != "/api/v1/observations/current/pf" || first && r.URL.Query().Get("generation") != expected.Observation.Generation || r.Header.Get("Origin") != "" {
					t.Error("PF transport selector")
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(data)
			})
			d, err := c.Read(context.Background(), "pf", url.Values{"generation": {expected.Observation.Generation}})
			if err != nil || d.PF == nil {
				t.Fatal("public PF response refused")
			}
			if name == "missing-native-error" {
				if d.PF.Facts != nil || d.PF.Count != nil {
					t.Fatal("missing became zero")
				}
			} else if d.PF.Facts.Enabled == nil || *d.PF.Facts.Enabled || d.PF.Facts.StateCount != expected.PF.Facts.StateCount {
				t.Fatal("false/string precision")
			}
			for _, query := range []url.Values{{"limit": {"1"}}, {"cursor": {"x"}}} {
				if _, err := c.Read(context.Background(), "pf", query); !errors.Is(err, ErrQuery) {
					t.Fatal("PF pagination accepted")
				}
			}
			if calls.Load() != 1 {
				t.Fatal("invalid query reached backend")
			}
			if _, err := c.Read(context.Background(), "pf", url.Values{"generation": {strings.Repeat("b", 32) + ".1"}}); !errors.Is(err, ErrResponse) {
				t.Fatal("generation fallback")
			}
			var summary Document
			if json.Unmarshal(vectors(t)["summary"], &summary) != nil {
				t.Fatal("summary")
			}
			summary.PF = d.PF
			if !validDocument(summary, "current") {
				t.Fatal("optional aggregate summary")
			}
			summary.PF = nil
			if !validDocument(summary, "current") {
				t.Fatal("unconfigured summary refused")
			}
		})
	}
}

func TestPFMalformedFactsAndAdditiveStatuses(t *testing.T) {
	seed := pfVectors(t)["ready-disabled-zero"]
	mutations := []func(map[string]any){
		func(p map[string]any) { delete(p["facts"].(map[string]any), "enabled") },
		func(p map[string]any) { p["facts"].(map[string]any)["enabled"] = nil },
		func(p map[string]any) { p["facts"].(map[string]any)["enabled"] = "false" },
		func(p map[string]any) { p["facts"].(map[string]any)["state_count"] = 0 },
		func(p map[string]any) { p["facts"].(map[string]any)["state_count"] = "01" },
		func(p map[string]any) { p["facts"].(map[string]any)["state_count"] = "18446744073709551616" },
		func(p map[string]any) { p["facts"] = nil },
		func(p map[string]any) { p["state"] = "missing" },
		func(p map[string]any) { p["count"] = 0 },
		func(p map[string]any) { p["facts_completed"] = nil },
	}
	for _, mutate := range mutations {
		var v map[string]any
		_ = json.Unmarshal(seed, &v)
		mutate(v["pf"].(map[string]any))
		data, _ := json.Marshal(v)
		c, _, _ := clientFixture(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(data)
		})
		if _, err := c.Read(context.Background(), "pf", nil); !errors.Is(err, ErrResponse) {
			t.Fatal("malformed PF facts accepted")
		}
	}
	var d Document
	_ = json.Unmarshal(seed, &d)
	d.PF.State, d.PF.Latest = "future-state", "future-status"
	if !validDocument(d, "pf") {
		t.Fatal("unknown additive status erased known facts")
	}
	d.PF.Facts = nil
	d.PF.Count, d.PF.FactsStarted, d.PF.FactsCompleted = nil, nil, nil
	if !validDocument(d, "pf") {
		t.Fatal("unknown status cannot express absence")
	}
	d.PF = nil
	if validDocument(d, "pf") {
		t.Fatal("PF success with no section")
	}
}

func FuzzPFDocument(f *testing.F) {
	f.Add([]byte("false"), "0", "ready")
	f.Add([]byte("true"), "18446744073709551615", "stale")
	f.Add([]byte("null"), "0", "missing")
	f.Fuzz(func(t *testing.T, enabled []byte, count, state string) {
		if len(enabled) > 256 || len(count) > 64 || len(state) > 128 {
			return
		}
		// Vary untrusted fact types and status while retaining a valid envelope.
		section := map[string]any{"state": state, "latest_status": "ready", "count": 1,
			"facts_started": "2026-10-08T00:00:00Z", "facts_completed": "2026-10-08T00:00:00Z",
			"facts": map[string]any{"enabled": json.RawMessage(enabled), "state_count": count}}
		data, err := json.Marshal(section)
		var pf PFSection
		if err != nil || json.Unmarshal(data, &pf) != nil || !validPF(&pf) {
			return
		}
		encoded, err := json.Marshal(pf)
		var again PFSection
		if err != nil || json.Unmarshal(encoded, &again) != nil || !validPF(&again) {
			t.Fatal("accepted facts lost on round trip")
		}
		if *pf.Facts.Enabled != *again.Facts.Enabled || pf.Facts.StateCount != again.Facts.StateCount {
			t.Fatal("PF bool/integer facts changed")
		}
	})
}
