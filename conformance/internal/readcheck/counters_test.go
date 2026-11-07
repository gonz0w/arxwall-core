// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

const counterText = "ARXWALL-COUNTERS-1\nem0\t1\t1500\t9007199254740993\t18446744073709551615\nlo0\t2\t32768\t0\t0\nEND\t2\n"

func TestKernelCounterFrameAndExactBounds(t *testing.T) {
	rows, ok := counterOracle([]byte(counterText))
	if !ok || len(rows) != 2 || rows[0].Received != 9007199254740993 || rows[0].Sent != 18446744073709551615 || rows[1].Received != 0 {
		t.Fatal("exact high and genuine zero totals")
	}
	for _, bad := range []string{"", strings.TrimSuffix(counterText, "\n"), strings.Replace(counterText, "END\t2", "END\t1", 1), strings.Replace(counterText, "ARXWALL-COUNTERS-1", "ARXWALL-COUNTERS-2", 1), strings.Replace(counterText, "lo0\t2", "em0\t2", 1), strings.Replace(counterText, "lo0\t2", "lo0\t1", 1), strings.Replace(counterText, "em0\t1", "em0\t0", 1), strings.Replace(counterText, "9007199254740993", "09007199254740993", 1), strings.Replace(counterText, "18446744073709551615", "18446744073709551616", 1), strings.Replace(counterText, "lo0", "lo/0", 1), strings.Replace(counterText, "lo0", "\xff", 1), counterText + "extra\n", strings.Replace(counterText, "\t0\t0", "\t-1\t0", 1), strings.Repeat(counterText, 50000)} {
		if rows, ok := counterOracle([]byte(bad)); ok || rows != nil {
			t.Fatal("malformed output acquired prefix facts")
		}
	}
	var b strings.Builder
	b.WriteString("ARXWALL-COUNTERS-1\n")
	for i := 1; i <= 4096; i++ {
		fmt.Fprintf(&b, "v%d\t%d\t1500\t0\t0\n", i, i)
	}
	b.WriteString("END\t4096\n")
	if rows, ok := counterOracle([]byte(b.String())); !ok || len(rows) != 4096 {
		t.Fatal("exact row limit")
	}
	if _, ok := counterOracle([]byte(strings.Replace(b.String(), "END\t4096", "v4097\t4097\t1500\t0\t0\nEND\t4097", 1))); ok {
		t.Fatal("row overflow")
	}
	for _, bad := range []string{"ARXWALL-COUNTERS-1\nEND\t0\n", strings.Replace(counterText, "em0", "abcdefghijklmnop", 1), strings.Replace(counterText, "32768", "4294967296", 1), strings.Replace(counterText, "lo0\t2", "lo0\t65536", 1), strings.Replace(counterText, "lo0", "lo\x000", 1)} {
		if _, ok := counterOracle([]byte(bad)); ok {
			t.Fatal("bounds or controls")
		}
	}
}

func counterVector(t *testing.T) object {
	t.Helper()
	v, e := decode(examples(t)["counter-precision"])
	if e != nil {
		t.Fatal(e)
	}
	items := []any{object{"name": "em0", "mtu": json.Number("1500"), "received_bytes": "9007199254740993", "sent_bytes": "18446744073709551615"}, object{"name": "lo0", "mtu": json.Number("32768"), "received_bytes": "0", "sent_bytes": "0"}}
	obj(v["section"])["count"] = json.Number("2")
	obj(v["page"])["items"], obj(v["page"])["total"] = items, json.Number("2")
	return v
}
func counterRows(v object) []object {
	rows := []object{}
	for _, item := range obj(v["page"])["items"].([]any) {
		rows = append(rows, obj(item))
	}
	return rows
}

func TestCounterBracketRejectsResetIdentityMissingAndSubstitution(t *testing.T) {
	before, _ := counterOracle([]byte(counterText))
	after := append([]kernelCounter{}, before...)
	after[0].Received += 100
	rows := counterRows(counterVector(t))
	if !counterBracket(before, after, rows) {
		t.Fatal("inclusive monotonic source bracket")
	}
	for _, mutate := range []func([]kernelCounter){func(x []kernelCounter) { x[0].Index++ }, func(x []kernelCounter) { x[0].MTU++ }, func(x []kernelCounter) { x[0].Name = "em1" }, func(x []kernelCounter) { x[0].Received-- }, func(x []kernelCounter) { x[0].Sent-- }, func(x []kernelCounter) { x[1] = x[0] }} {
		changed := append([]kernelCounter{}, before...)
		mutate(changed)
		if counterBracket(before, changed, rows) {
			t.Fatal("changed identity or reset accepted")
		}
	}
	for key, bad := range map[string]any{"name": "em1", "mtu": json.Number("1400"), "received_bytes": "0", "sent_bytes": "9007199254740993"} {
		changed := counterRows(counterVector(t))
		changed[0][key] = bad
		if counterBracket(before, after, changed) {
			t.Fatal("wrong public field", key)
		}
	}
	for _, bad := range []any{json.Number("1"), nil, "01", "-1", "18446744073709551616"} {
		changed := counterRows(counterVector(t))
		changed[1]["received_bytes"] = bad
		if counterBracket(before, after, changed) {
			t.Fatal("precision or zero substitution")
		}
	}
	changed := counterRows(counterVector(t))
	changed[0]["received_bytes"] = "9007199254741094"
	if counterBracket(before, after, changed) || counterBracket(before, after, rows[:1]) || counterBracket(before[:1], after, rows) || counterBracket(before, after[:1], rows) || counterBracket(before, after, []object{rows[0], rows[0]}) {
		t.Fatal("out of range, missing or duplicate source")
	}
	if !counterBracket(before, after, []object{rows[1], rows[0]}) {
		t.Fatal("native source order is not a public identity")
	}
	for key := range rows[0] {
		changed := counterRows(counterVector(t))
		delete(changed[0], key)
		if _, ok := publicCounter(changed[0]); ok {
			t.Fatal("missing field", key)
		}
	}
}

func TestCounterObservedZeroMTUIsExactAndMissingIsRejected(t *testing.T) {
	rows, ok := counterOracle([]byte(strings.Replace(counterText, "1500", "0", 1)))
	if !ok || rows[0].MTU != 0 {
		t.Fatal("native virtual interface may report an observed zero MTU")
	}
	v := counterVector(t)
	counterRows(v)[0]["mtu"] = json.Number("0")
	if !counterBracket(rows, rows, counterRows(v)) || !counterHTML([]byte(counterMarkup(v)), v) {
		t.Fatal("observed zero must remain exact through source and HTML")
	}
	for _, bad := range []any{nil, json.Number("-1"), "0", json.Number("4294967296")} {
		changed := counterRows(counterVector(t))
		changed[0]["mtu"] = bad
		if _, ok := publicCounter(changed[0]); ok {
			t.Fatal("missing or invalid MTU is not genuine zero")
		}
	}
}

func TestCounterSuccessfulIntervalAndPinnedPage(t *testing.T) {
	v := counterVector(t)
	section := obj(v["section"])
	start, end := timeValue(section["facts_started"]), timeValue(section["facts_completed"])
	if !counterInterval(section, start.Add(-time.Second), end.Add(time.Second)) || !sameCounterPage(v, counterVector(t)) {
		t.Fatal("valid bracket/page")
	}
	if counterInterval(section, start.Add(time.Nanosecond), end.Add(time.Second)) || counterInterval(section, start.Add(-time.Second), end.Add(-time.Nanosecond)) {
		t.Fatal("old/future collection")
	}
	for key, bad := range map[string]any{"state": "stale", "latest_status": "timeout", "facts_started": nil, "facts_completed": "invalid", "attempt_started": "2020-01-01T00:00:00Z", "attempt_completed": "2020-01-01T00:00:00Z"} {
		changed := obj(counterVector(t)["section"])
		changed[key] = bad
		if counterInterval(changed, start.Add(-time.Second), end.Add(time.Second)) {
			t.Fatal("dishonest interval", key)
		}
	}
	for _, key := range []string{"started", "completed", "routing_table", "stopped", "generation"} {
		changed := counterVector(t)
		obj(changed["observation"])[key] = nil
		if sameCounterPage(v, changed) {
			t.Fatal("changed observation", key)
		}
	}
	changed := counterVector(t)
	obj(changed["observation"])["as_of"] = "2030-01-01T00:00:00Z"
	if !sameCounterPage(v, changed) {
		t.Fatal("view time may change")
	}
	changed = counterVector(t)
	obj(changed["section"])["facts_completed"] = "2020-01-01T00:00:00Z"
	if sameCounterPage(v, changed) {
		t.Fatal("changed successful timestamp")
	}
	changed = counterVector(t)
	counterRows(changed)[0]["received_bytes"] = "9007199254740992"
	if sameCounterPage(v, changed) {
		t.Fatal("rounded pin")
	}
}

func counterMarkup(v object) string {
	out := `Observation <code>` + generation(v) + `</code><div class="table-scroll" role="region" aria-label="Interface counters" tabindex="0"><table><tbody>`
	for _, r := range counterRows(v) {
		out += `<tr><th scope="row" class="mono">` + text(r["name"]) + `</th><td class="mono">` + text(r["received_bytes"]) + `</td><td class="mono">` + text(r["sent_bytes"]) + `</td><td>` + string(r["mtu"].(json.Number)) + `</td><td><a href="/traffic?interface=` + text(r["name"]) + `&amp;generation=` + generation(v) + `">View ` + text(r["name"]) + ` history</a></td></tr>`
	}
	return out + `</tbody></table></div>`
}
func TestCounterHTMLRejectsCrossRowMixingAndPrecisionLoss(t *testing.T) {
	v := counterVector(t)
	good := counterMarkup(v)
	if !counterHTML([]byte(good), v) {
		t.Fatal("literal exact row cells")
	}
	for _, bad := range []string{strings.Replace(good, "9007199254740993", "9007199254740992", 1), strings.Replace(good, "1500", "1400", 1), strings.Replace(good, ">0</td>", ">Unavailable</td>", 1), strings.Replace(good, "interface=em0", "interface=lo0", 1), strings.Replace(good, "View em0", "View lo0", 1), strings.Replace(good, "<tbody>", "<tbody><tr><td>extra</td></tr>", 1), strings.Replace(good, "Interface counters", "Other counters", 1), strings.Replace(good, "</table>", "</table><table></table>", 1), strings.Replace(good, "</tbody>", "</tbody><tbody></tbody>", 1), good + `<script>alert(1)</script>`} {
		if counterHTML([]byte(bad), v) {
			t.Fatal("wrong row, source link, precision or structure")
		}
	}
	swapped := counterVector(t)
	obj(swapped["page"])["items"] = []any{counterRows(v)[1], counterRows(v)[0]}
	if counterHTML([]byte(counterMarkup(swapped)), v) {
		t.Fatal("cross-row cell presence")
	}
	missing := counterVector(t)
	obj(missing["page"])["items"] = []any{counterRows(v)[0], counterRows(v)[0]}
	if counterHTML([]byte(counterMarkup(missing)), v) {
		t.Fatal("substituted row")
	}
}

func FuzzKernelCounterAndPublicRows(f *testing.F) {
	f.Add([]byte(counterText))
	f.Add([]byte("ARXWALL-COUNTERS-1\nEND\t0\n"))
	f.Add([]byte(`{"version":1,"name":"em0","mtu":1500,"received_bytes":"9007199254740993","sent_bytes":"0"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		rows, ok := counterOracle(data)
		if ok && (len(rows) == 0 || len(rows) > 4096) {
			t.Fatal("oracle bounds")
		}
		if !ok && rows != nil {
			t.Fatal("prefix facts")
		}
		if v, e := decode(data); e == nil {
			if r, ok := publicCounter(v); ok && (r.MTU < 0 || !routeName(r.Name)) {
				t.Fatal("public bounds")
			}
		}
	})
}
