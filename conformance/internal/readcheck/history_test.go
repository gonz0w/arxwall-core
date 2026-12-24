// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"
)

func historyExample(t testing.TB, name string) object {
	t.Helper()
	fixtures, e := fixtureDocuments("history-v1-examples.json")
	if e != nil {
		t.Fatal(e)
	}
	v, e := decode(fixtures[name])
	if e != nil {
		t.Fatal(e)
	}
	return v
}
func TestIndependentHistoryVectorsAndIntegerRounding(t *testing.T) {
	fixtures, e := fixtureDocuments("history-v1-examples.json")
	if e != nil || len(fixtures) != 7 {
		t.Fatal("public vectors")
	}
	for name, data := range fixtures {
		t.Run(name, func(t *testing.T) {
			v, e := decode(data)
			if e != nil {
				t.Fatal(e)
			}
			points, e := history(v, "em0", generation(v))
			if e != nil || len(points) != 2 {
				t.Fatal("published history rejected")
			}
			want := name == "exact-totals-and-delta" || name == "zero-delta"
			if continuousPair(points[0], points[1]) != want {
				t.Fatal("gap/zero difference")
			}
		})
	}
	for _, tc := range []struct{ bytes, ns, want string }{
		{"18446744073709551615", "10000000000", "1844674407370955161.50"},
		{"9007199254740993", "1000000000", "9007199254740993.00"},
		{"0", "1", "0.00"}, {"1", "30000000000", "0.03"}, {"1", "2000000000", "0.50"}, {"1", "16000000000", "0.06"},
	} {
		if roundedRate(tc.bytes, tc.ns) != tc.want {
			t.Fatal("integer quotient/remainder precision")
		}
	}
}
func TestIndependentHistoryRejectsContradictions(t *testing.T) {
	mutations := map[string]func(object){
		"missing nullable totals": func(v object) { p := obj(obj(v["history"])["samples"].([]any)[1]); delete(p, "totals") },
		"missing identity clue":   func(v object) { p := obj(obj(v["history"])["samples"].([]any)[0]); delete(obj(p["identity"]), "flags") },
		"wrong selector":          func(v object) { obj(v["history"])["interface"] = "other" },
		"wrong capacity":          func(v object) { obj(v["history"])["max_samples"] = json.Number("361") },
		"numeric bytes": func(v object) {
			p := obj(obj(v["history"])["samples"].([]any)[1])
			obj(p["totals"])["received_bytes"] = json.Number("1")
		},
		"wrong difference": func(v object) {
			p := obj(obj(v["history"])["samples"].([]any)[1])
			obj(p["delta"])["received_bytes"] = "0"
		},
		"wrong elapsed": func(v object) { p := obj(obj(v["history"])["samples"].([]any)[1]); obj(p["delta"])["elapsed_ns"] = "1" },
		"missing delta": func(v object) { p := obj(obj(v["history"])["samples"].([]any)[1]); p["delta"] = nil },
		"duplicate source": func(v object) {
			p := obj(obj(v["history"])["samples"].([]any)[1])
			p["generation"] = obj(obj(v["history"])["samples"].([]any)[0])["generation"]
		},
		"different context": func(v object) {
			p := obj(obj(v["history"])["samples"].([]any)[1])
			p["generation"] = strings.Repeat("b", 32) + ".2"
		},
		"overlap": func(v object) {
			p := obj(obj(v["history"])["samples"].([]any)[1])
			p["counter_started"] = "2026-10-07T23:59:59Z"
		},
		"reset with delta": func(v object) { p := obj(obj(v["history"])["samples"].([]any)[1]); p["continuity"] = "counter-reset" },
		"identity change": func(v object) {
			p := obj(obj(v["history"])["samples"].([]any)[1])
			obj(p["identity"])["index"] = json.Number("7")
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			v := historyExample(t, "exact-totals-and-delta")
			mutate(v)
			if _, e := history(v, "em0", generation(v)); e == nil {
				t.Fatal("contradictory history accepted")
			}
		})
	}
	v := historyExample(t, "zero-delta")
	points, e := history(v, "em0", strings.Repeat("c", 32)+".2")
	if e == nil || points != nil {
		t.Fatal("generation mismatch")
	}
	for _, field := range []string{"continuity", "counter_status", "interface_status"} {
		v := historyExample(t, "zero-delta")
		p := obj(obj(v["history"])["samples"].([]any)[1])
		p[field] = "future-semantics"
		points, e := history(v, "em0", generation(v))
		if e != nil || continuousPair(points[0], points[1]) {
			t.Fatal("unknown value inferred")
		}
	}
}
func TestHistorySampleCapAndGapRecovery(t *testing.T) {
	v := historyExample(t, "zero-delta")
	h := obj(v["history"])
	original := h["samples"].([]any)
	values := []any{original[0]}
	base := timeValue(obj(original[0])["counter_completed"])
	for i := 1; i < 360; i++ {
		data, _ := json.Marshal(original[1])
		d := json.NewDecoder(strings.NewReader(string(data)))
		d.UseNumber()
		var p object
		d.Decode(&p)
		p["generation"] = strings.Split(generation(v), ".")[0] + "." + strconv.Itoa(i+1)
		at := base.Add(time.Duration(i) * 10 * time.Second).Format(time.RFC3339Nano)
		for _, key := range []string{"counter_started", "counter_completed", "interface_started", "interface_completed"} {
			p[key] = at
		}
		values = append(values, p)
	}
	h["samples"] = values
	obj(v["observation"])["generation"] = obj(values[359])["generation"]
	obj(v["observation"])["completed"] = obj(values[359])["counter_completed"]
	if points, e := history(v, "em0", generation(v)); e != nil || len(points) != 360 {
		t.Fatal("bounded full window rejected")
	}
	h["samples"] = append(values, values[359])
	if _, e := history(v, "em0", generation(v)); e == nil {
		t.Fatal("oversized window accepted")
	}
	// Unknown source status interrupts the next slope even if a newer continuous
	// claim attaches a numerically plausible delta. Raw points remain visible.
	h["samples"] = values[:3]
	obj(v["observation"])["generation"] = obj(values[2])["generation"]
	obj(v["observation"])["completed"] = obj(values[2])["counter_completed"]
	obj(values[1])["counter_status"] = "future-status"
	points, e := history(v, "em0", generation(v))
	if e != nil || continuousPair(points[0], points[1]) || continuousPair(points[1], points[2]) {
		t.Fatal("unknown gap bridged")
	}
}

const zeroHistoryHTML = `<p>Observation <code>01000000000000000000000000000000.2</code></p>
<svg role="img" aria-labelledby="traffic-title traffic-description"><line class="chart-axis" x1="65" y1="40" x2="65" y2="230"></line><line class="chart-axis" x1="65" y1="230" x2="705" y2="230"></line><line class="received-line" x1="65.00" x2="705.00" y1="230.00" y2="230.00"></line><line class="sent-line" x1="65.00" x2="705.00" y1="230.00" y2="230.00"></line></svg>
<div aria-label="Traffic history data"><table><tbody>
<tr><th>2026-10-08 00:00:00 UTC<br>to 2026-10-08 00:00:00 UTC</th><td>baseline<br>Rate unavailable</td><td>ready / ready</td><td>0</td><td>0</td><td>Unavailable</td><td>Unavailable</td><td>Unavailable</td><td>Unavailable</td><td>Unavailable</td><td>01000000000000000000000000000000.1</td><td>2026-10-08 00:00:00 UTC<br>to 2026-10-08 00:00:00 UTC</td></tr>
<tr><th>2026-10-08 00:00:10 UTC<br>to 2026-10-08 00:00:10 UTC</th><td>continuous</td><td>ready / ready</td><td>0</td><td>0</td><td>0</td><td>0</td><td>10000000000</td><td>0.00</td><td>0.00</td><td>01000000000000000000000000000000.2</td><td>2026-10-08 00:00:09 UTC<br>to 2026-10-08 00:00:09 UTC</td></tr>
</tbody></table></div>`

func TestHTMLOracleRejectsWrongRowsAndChartCoordinates(t *testing.T) {
	v := historyExample(t, "zero-delta")
	if !historyHTML([]byte(zeroHistoryHTML), v) {
		t.Fatal("zero HTML fixture")
	}
	for _, body := range []string{
		strings.Replace(zeroHistoryHTML, "<td>10000000000</td>", "<td>1</td>", 1),
		strings.Replace(zeroHistoryHTML, "<td>0.00</td>", "<td>0.01</td>", 1),
		strings.Replace(zeroHistoryHTML, `x1="65.00"`, `x1="300.00"`, 1),
		strings.Replace(zeroHistoryHTML, `y1="230.00"`, `y1="200.00"`, 1),
		strings.Replace(zeroHistoryHTML, `class="received-line"`, `class="omitted-line"`, 1),
		strings.Replace(zeroHistoryHTML, "</tbody>", "<tr><td>extra</td></tr></tbody>", 1),
		"<script>untrusted</script>" + zeroHistoryHTML,
	} {
		if historyHTML([]byte(body), v) {
			t.Fatal("wrong public chart/table accepted")
		}
	}
}
func FuzzHistoryEnvelopeAndHTML(f *testing.F) {
	fixtures, e := fixtureDocuments("history-v1-examples.json")
	if e != nil {
		f.Fatal(e)
	}
	for _, data := range fixtures {
		f.Add(data, []byte(zeroHistoryHTML))
	}
	f.Add([]byte(`{"version":1}`), []byte("<table>"))
	f.Fuzz(func(t *testing.T, data, body []byte) {
		if len(body) > 2<<20 {
			return
		}
		v, e := decode(data)
		if e != nil {
			return
		}
		name := text(obj(v["history"])["interface"])
		if _, e = history(v, name, generation(v)); e != nil {
			return
		}
		_ = historyHTML(body, v)
		_ = trafficSummaryHTML(body, v, time.Time{}, time.Time{})
	})
}

func TestExpiredTrafficCannotRetainEvidence(t *testing.T) {
	r := response{status: 410, body: []byte("<p>generation_expired</p>")}
	if !expiredHistory(r) {
		t.Fatal("missing history explanation rejected")
	}
	for _, stale := range []string{`<svg></svg>`, `<div id="traffic-sources"></div>`,
		`<template id="traffic-chart-data"></template>`, `<script>bad()</script>`} {
		if expiredHistory(response{status: 410, body: append(r.body, stale...)}) {
			t.Errorf("expired history retained %s", stale)
		}
	}
}

func TestHistoryCounterResetEvidence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(object, object)
		valid  bool
	}{
		{"nonzero receive drop", func(a, b object) {}, true},
		{"send drop above float precision", func(a, b object) {
			obj(a["totals"])["sent_bytes"] = "9007199254740993"
			obj(b["totals"])["sent_bytes"] = "9007199254740992"
			obj(b["totals"])["received_bytes"] = "11"
		}, true},
		{"equal totals", func(a, b object) { b["totals"] = a["totals"] }, false},
		{"increase", func(a, b object) { obj(b["totals"])["received_bytes"] = "11" }, false},
		{"changed interface", func(a, b object) { obj(b["identity"])["index"] = json.Number("2") }, false},
		{"missing identity", func(a, b object) { b["identity"] = nil; b["interface_status"] = "timeout" }, false},
		{"missing totals", func(a, b object) { a["totals"] = nil; a["counter_status"] = "native-error" }, false},
		{"overlap", func(a, b object) { b["counter_started"] = "2026-10-07T23:59:59Z" }, false},
		{"thirty seconds", func(a, b object) {
			a["counter_started"] = "2026-10-07T23:59:40Z"
			a["counter_completed"] = a["counter_started"]
		}, true},
		{"late sample", func(a, b object) {
			a["counter_started"] = "2026-10-07T23:59:39Z"
			a["counter_completed"] = a["counter_started"]
		}, false},
		{"drop hidden as baseline", func(a, b object) { b["continuity"] = "baseline" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := historyExample(t, "counter-reset")
			points := obj(v["history"])["samples"].([]any)
			tc.change(obj(points[0]), obj(points[1]))
			if _, err := history(v, "em0", generation(v)); (err == nil) != tc.valid {
				t.Fatalf("accepted = %v, want %v", err == nil, tc.valid)
			}
		})
	}
}

func TestHistoryResetRecoveryWindow(t *testing.T) {
	fixtures, err := fixtureDocuments("history-v1-examples.json")
	if err != nil {
		t.Fatal(err)
	}
	v, err := decode(ordinaryWindowFixtures(fixtures)["ordinary-window-reset-recovery"])
	if err != nil {
		t.Fatal(err)
	}
	points, err := history(v, "em0", generation(v))
	if err != nil || len(points) != 5 || points[4]["generation"] != generation(v) {
		t.Fatal("incomplete reset window")
	}
	for i, want := range []string{"baseline", "counter-reset", "continuous", "interface-missing", "baseline"} {
		if points[i]["continuity"] != want || (points[i]["delta"] != nil) != (i == 2) {
			t.Fatalf("wrong transition at sample %d", i)
		}
	}
	if obj(points[1]["totals"])["received_bytes"] != "7" || obj(points[2]["delta"])["received_bytes"] != "0" || obj(points[2]["delta"])["sent_bytes"] != "0" ||
		!missingNativeHistoryPoint(points[3]) || !zeroNativeHistoryPoint(points[4]) || sameClues(points[2]["identity"], points[4]["identity"]) {
		t.Fatal("lost reset, idle or recreation evidence")
	}
	obj(v["history"])["samples"] = obj(v["history"])["samples"].([]any)[1:]
	if _, err = history(v, "em0", generation(v)); err != nil {
		t.Fatal("clipped reset rejected")
	}
	// Filtering can also leave a hole inside a window. The visible points
	// on either side are not a pair, even when their counters happen to fall.
	samples := obj(v["history"])["samples"].([]any)
	obj(v["history"])["samples"] = append([]any{points[0]}, samples[1:]...)
	idle := points[2]
	if _, err = history(v, "em0", generation(v)); err == nil {
		t.Fatal("slope across excluded predecessor accepted")
	}
	idle["continuity"], idle["delta"] = "baseline", nil
	if _, err = history(v, "em0", generation(v)); err != nil {
		t.Fatal("baseline after excluded predecessor rejected")
	}
	idle["continuity"] = "counter-reset"
	obj(idle["totals"])["received_bytes"] = "110"
	if _, err = history(v, "em0", generation(v)); err != nil {
		t.Fatal("reset compared to nonadjacent sample")
	}
}
