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
	"testing"
	"time"
)

func historyVectors(t testing.TB) map[string]json.RawMessage {
	t.Helper()
	data, err := os.ReadFile("../../testdata/history-v1-examples.json")
	if err != nil {
		t.Fatal(err)
	}
	var packet struct {
		Fixtures []struct {
			Name     string
			Response json.RawMessage
		}
	}
	if json.Unmarshal(data, &packet) != nil || len(packet.Fixtures) != 7 {
		t.Fatal("history vectors")
	}
	out := map[string]json.RawMessage{}
	for _, v := range packet.Fixtures {
		out[v.Name] = v.Response
	}
	return out
}
func historyDocument(t testing.TB, name string) Document {
	t.Helper()
	var d Document
	if json.Unmarshal(historyVectors(t)[name], &d) != nil {
		t.Fatal("history JSON")
	}
	return d
}
func TestPublishedHistoryHTTPAndExactSelection(t *testing.T) {
	for name, data := range historyVectors(t) {
		t.Run(name, func(t *testing.T) {
			var d Document
			json.Unmarshal(data, &d)
			if !validDocument(d, "history") {
				t.Fatal("published history rejected")
			}
			requests := 0
			c, _, _ := clientFixture(t, func(w http.ResponseWriter, r *http.Request) {
				requests++
				if r.Method != "GET" || r.URL.Path != "/api/v1/observations/current/history" || (r.URL.Query().Get("interface") != "em0" && r.URL.Query().Get("interface") != "other") || r.Header.Get("Origin") != "" {
					t.Error("history request")
				}
				w.Header().Set("Content-Type", "application/json")
				w.Write(data)
			})
			q := url.Values{"interface": {"em0"}, "generation": {d.Observation.Generation}}
			got, err := c.Read(context.Background(), "history", q)
			if err != nil || got.History.Interface != "em0" {
				t.Fatal("history HTTP")
			}
			q.Set("generation", strings.Repeat("b", 32)+".1")
			if _, err = c.Read(context.Background(), "history", q); !errors.Is(err, ErrResponse) {
				t.Fatal("generation fallback")
			}
			q.Del("generation")
			q.Set("interface", "other")
			if _, err = c.Read(context.Background(), "history", q); !errors.Is(err, ErrResponse) {
				t.Fatal("name mismatch")
			}
			if requests != 3 {
				t.Fatal("unexpected retry")
			}
			if name == "exact-totals-and-delta" && got.History.Samples[1].Totals.Received != "18446744073709551615" {
				t.Fatal("precision loss")
			}
		})
	}
}
func TestHistoryValidationAndUnknownGaps(t *testing.T) {
	for name, mutate := range map[string]func(*Document){
		"missing history":         func(d *Document) { d.History = nil },
		"missing section":         func(d *Document) { d.Counters = nil },
		"missing identity scalar": func(d *Document) { d.History.Samples[0].Identity.Index = nil },
		"oversize":                func(d *Document) { d.History.Samples = make([]Sample, 361) },
		"duplicate generation":    func(d *Document) { d.History.Samples[1].Generation = d.History.Samples[0].Generation },
		"future generation":       func(d *Document) { d.History.Samples[1].Generation = strings.Repeat("a", 32) + ".3" },
		"future time":             func(d *Document) { d.History.Samples[1].CounterCompleted = d.Observation.Completed.Add(time.Second) },
		"missing time":            func(d *Document) { d.History.Samples[1].CounterStarted = time.Time{} },
		"wrong delta":             func(d *Document) { d.History.Samples[1].Delta.Received = "0" },
		"wrong duration":          func(d *Document) { d.History.Samples[1].Delta.Elapsed = "1" },
		"counter number overflow": func(d *Document) { d.History.Samples[1].Totals.Received = "18446744073709551616" },
		"reset with delta":        func(d *Document) { d.History.Samples[1].Continuity = "counter-reset" },
		"first delta":             func(d *Document) { d.History.Samples[0].Delta = d.History.Samples[1].Delta },
		"overlap": func(d *Document) {
			d.History.Samples[1].CounterStarted = d.History.Samples[0].CounterCompleted.Add(-time.Second)
		},
		"identity mismatch": func(d *Document) { n := uint32(8); d.History.Samples[1].Identity.Index = &n },
	} {
		t.Run(name, func(t *testing.T) {
			d := historyDocument(t, "exact-totals-and-delta")
			mutate(&d)
			if validDocument(d, "history") {
				t.Fatal("invalid history accepted")
			}
		})
	}
	d := historyDocument(t, "exact-totals-and-delta")
	d.History.Samples[1].Continuity = "future-continuity"
	if !validDocument(d, "history") || RateInterval(d.History.Samples[0], d.History.Samples[1]) {
		t.Fatal("unknown continuity inferred")
	}
	d = historyDocument(t, "counter-failure")
	d.History.Samples[1].CounterStatus = "future-result"
	if !validDocument(d, "history") || RateInterval(d.History.Samples[0], d.History.Samples[1]) {
		t.Fatal("unknown status inferred")
	}
	d = historyDocument(t, "zero-delta")
	if !RateInterval(d.History.Samples[0], d.History.Samples[1]) {
		t.Fatal("real zero unavailable")
	}
}
func TestHistorySelectors(t *testing.T) {
	for _, raw := range []string{"", "interface=", "interface=em0&interface=em1", "interface=em0&limit=1", "interface=em0&cursor=x", "interface=em0&generation=x", "interface=%FF", "interface=%00", "interface=" + strings.Repeat("x", 257), "interface=" + strings.Repeat("%41", 256), "interface=em0&token=x"} {
		if _, err := HistoryQuery(raw); err != ErrQuery {
			t.Fatalf("bad history query accepted: %q", raw)
		}
	}
	for _, name := range []string{"em0", "vlan 1", "<&\"?"} {
		q, err := HistoryQuery(url.Values{"interface": {name}}.Encode())
		if err != nil || q.Get("interface") != name {
			t.Fatal("name encoding")
		}
	}
}
func FuzzHistoryDocument(f *testing.F) {
	for _, data := range historyVectors(f) {
		f.Add([]byte(data))
	}
	f.Add([]byte(`{"version":1,"history":null}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 2<<20 {
			return
		}
		var d Document
		if json.Unmarshal(data, &d) != nil || !validDocument(d, "history") {
			return
		}
		for i, s := range d.History.Samples {
			if i == 0 {
				continue
			}
			if RateInterval(d.History.Samples[i-1], s) {
				if s.Delta == nil || s.Totals == nil || s.Delta.Elapsed == "0" {
					t.Fatal("invalid estimate")
				}
			}
		}
	})
}
func FuzzHistorySelectors(f *testing.F) {
	for _, raw := range []string{"interface=em0", "interface=%00", "interface=em0&limit=1", "interface=" + strings.Repeat("é", 100), ""} {
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		q, err := HistoryQuery(raw)
		if err == nil {
			if _, err = HistoryQuery(q.Encode()); err != nil {
				t.Fatal("unstable query")
			}
		}
	})
}
