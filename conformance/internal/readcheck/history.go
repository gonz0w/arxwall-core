// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"embed"
	"encoding/json"
	"html"
	"math"
	"math/big"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

//go:embed fixtures/service-checks-v1-examples.json fixtures/history-v1-examples.json fixtures/management-v1-examples.json fixtures/pf-v1-examples.json fixtures/pf-rules-v1-examples.json fixtures/provenance.json fixtures/services-v1-examples.json
var publicFixtures embed.FS

func fixtureDocuments(name string) (map[string][]byte, error) {
	b, e := publicFixtures.ReadFile("fixtures/" + name)
	if e != nil {
		return nil, errContract
	}
	var packet struct {
		Fixtures []struct {
			Name     string
			Response json.RawMessage
		}
	}
	if json.Unmarshal(b, &packet) != nil || len(packet.Fixtures) == 0 {
		return nil, errContract
	}
	out := map[string][]byte{}
	for _, f := range packet.Fixtures {
		if _, found := out[f.Name]; found {
			return nil, errContract
		}
		out[f.Name] = f.Response
	}
	return out, nil
}
func historyName(name string) bool {
	if name == "" || len(name) > 256 || !utf8.ValidString(name) {
		return false
	}
	for _, c := range name {
		if unicode.IsControl(c) {
			return false
		}
	}
	return true
}
func timeValue(v any) time.Time { t, _ := time.Parse(time.RFC3339Nano, text(v)); return t }
func sequence(id string) uint64 {
	parts := strings.Split(id, ".")
	if len(parts) != 2 {
		return 0
	}
	n, _ := strconv.ParseUint(parts[1], 10, 64)
	return n
}
func boundedText(v any) bool {
	s, ok := v.(string)
	return ok && s != "" && len(s) <= 64 && utf8.ValidString(s)
}
func identity(v any) bool {
	m := obj(v)
	if m == nil {
		return false
	}
	for _, k := range []string{"index", "mtu", "routing_domain", "flags"} {
		if _, ok := integer(m[k], 1<<32-1); !ok {
			return false
		}
	}
	return true
}
func bytesPair(v any) bool {
	m := obj(v)
	return m != nil && decimal(m["received_bytes"]) && decimal(m["sent_bytes"])
}
func sameClues(a, b any) bool {
	if !identity(a) || !identity(b) {
		return false
	}
	x, y := obj(a), obj(b)
	for _, k := range []string{"index", "mtu", "routing_domain", "flags"} {
		if x[k] != y[k] {
			return false
		}
	}
	return true
}
func knownContinuity(s string) bool {
	switch s {
	case "baseline", "continuous", "counter-reset", "identity-changed", "timing-gap", "identity-unavailable", "counter-unavailable", "interface-missing":
		return true
	}
	return false
}
func knownStatus(s string) bool {
	switch s {
	case "ready", "unsupported", "permission-denied", "timeout", "malformed-output", "limit-exceeded", "native-error", "canceled", "not-collected":
		return true
	}
	return false
}
func knownHistoryPoint(p object) bool {
	return knownContinuity(text(p["continuity"])) && knownStatus(text(p["counter_status"])) && knownStatus(text(p["interface_status"]))
}
func exactDifference(a, b, d any) bool {
	if !decimal(a) || !decimal(b) || !decimal(d) {
		return false
	}
	x, _ := new(big.Int).SetString(text(a), 10)
	y, _ := new(big.Int).SetString(text(b), 10)
	return y.Cmp(x) >= 0 && new(big.Int).Sub(y, x).String() == text(d)
}
func comparableCounters(a, b object) bool {
	if !knownContinuity(text(a["continuity"])) || a["counter_status"] != "ready" || b["counter_status"] != "ready" || a["interface_status"] != "ready" || b["interface_status"] != "ready" || !sameClues(a["identity"], b["identity"]) || !bytesPair(a["totals"]) || !bytesPair(b["totals"]) {
		return false
	}
	previous, current := timeValue(a["counter_completed"]), timeValue(b["counter_completed"])
	elapsed := current.Sub(previous)
	return elapsed > 0 && elapsed <= 30*time.Second &&
		!timeValue(b["counter_started"]).Before(previous) &&
		!timeValue(a["counter_started"]).After(previous) &&
		!timeValue(b["counter_started"]).After(current)
}

// Compare canonical unsigned decimal strings without subtracting across a reset.
func counterDrop(a, b object) bool {
	if !comparableCounters(a, b) {
		return false
	}
	for _, key := range []string{"received_bytes", "sent_bytes"} {
		before, after := text(obj(a["totals"])[key]), text(obj(b["totals"])[key])
		if len(after) < len(before) || len(after) == len(before) && after < before {
			return true
		}
	}
	return false
}

func continuousPair(a, b object) bool {
	if b["continuity"] != "continuous" || !comparableCounters(a, b) {
		return false
	}
	elapsed := timeValue(b["counter_completed"]).Sub(timeValue(a["counter_completed"]))
	d, x, y := obj(b["delta"]), obj(a["totals"]), obj(b["totals"])
	return d != nil && decimal(d["elapsed_ns"]) && text(d["elapsed_ns"]) == strconv.FormatInt(int64(elapsed), 10) && exactDifference(x["received_bytes"], y["received_bytes"], d["received_bytes"]) && exactDifference(x["sent_bytes"], y["sent_bytes"], d["sent_bytes"])
}

func validHistoryTransition(previous, current object) bool {
	// Additive values remain visible but cannot support an inferred rate.
	if !knownHistoryPoint(previous) || !knownHistoryPoint(current) {
		return true
	}
	if current["continuity"] == "continuous" {
		return continuousPair(previous, current)
	}
	return (current["continuity"] == "counter-reset") == counterDrop(previous, current)
}

func history(v object, name, selected string) ([]object, error) {
	if !observation(v, selected) || !section(v["interfaces"]) || !section(v["counters"]) {
		return nil, errContract
	}
	h := obj(v["history"])
	if h == nil || !historyName(name) || h["interface"] != name || h["max_samples"] != json.Number("360") || h["window_seconds"] != json.Number("3600") {
		return nil, errContract
	}
	values, ok := h["samples"].([]any)
	if !ok || len(values) < 1 || len(values) > 360 {
		return nil, errContract
	}
	end := timeValue(obj(v["observation"])["completed"])
	result := make([]object, 0, len(values))
	var last uint64
	for _, value := range values {
		p := obj(value)
		if p == nil {
			return nil, errContract
		}
		id := text(p["generation"])
		n := sequence(id)
		if !validGeneration(id) || strings.Split(id, ".")[0] != strings.Split(generation(v), ".")[0] || n <= last || n > sequence(generation(v)) {
			return nil, errContract
		}
		for _, k := range []string{"counter_status", "interface_status", "continuity"} {
			if !boundedText(p[k]) {
				return nil, errContract
			}
		}
		for _, k := range []string{"counter_started", "counter_completed", "interface_started", "interface_completed"} {
			if !timestamp(p[k]) || !strings.HasSuffix(text(p[k]), "Z") {
				return nil, errContract
			}
		}
		t := timeValue(p["counter_completed"])
		if t.After(end) || t.Before(end.Add(-time.Hour)) {
			return nil, errContract
		}
		for _, k := range []string{"totals", "identity", "delta"} {
			if _, present := p[k]; !present {
				return nil, errContract
			}
		}
		if p["totals"] != nil && (!bytesPair(p["totals"]) || knownStatus(text(p["counter_status"])) && p["counter_status"] != "ready") {
			return nil, errContract
		}
		if p["identity"] != nil && !identity(p["identity"]) {
			return nil, errContract
		}
		if p["delta"] != nil && (!bytesPair(p["delta"]) || !decimal(obj(p["delta"])["elapsed_ns"]) || knownContinuity(text(p["continuity"])) && p["continuity"] != "continuous") {
			return nil, errContract
		}
		// Clipping preserves reset labels but can hide their predecessors.
		// Do not compare nonadjacent totals or allow a slope across the hole.
		if len(result) == 0 || n-last != 1 {
			if p["delta"] != nil || knownHistoryPoint(p) && p["continuity"] == "continuous" {
				return nil, errContract
			}
		} else if !validHistoryTransition(result[len(result)-1], p) {
			return nil, errContract
		}
		last = n
		result = append(result, p)
	}
	return result, nil
}

// roundedRate uses integer quotient/remainder as a precision oracle rather than
// relying on the product's rate implementation or floating-point normalization.
func roundedRate(bytes, elapsed string) string {
	b, bok := new(big.Int).SetString(bytes, 10)
	n, nok := new(big.Int).SetString(elapsed, 10)
	if !bok || !nok || n.Sign() <= 0 {
		return "Unavailable"
	}
	b.Mul(b, big.NewInt(100_000_000_000))
	q, r := new(big.Int), new(big.Int)
	q.QuoRem(b, n, r)
	if r.Lsh(r, 1).Cmp(n) >= 0 {
		q.Add(q, big.NewInt(1))
	}
	whole, fraction := new(big.Int), new(big.Int)
	whole.QuoRem(q, big.NewInt(100), fraction)
	return whole.String() + "." + fmtTwo(fraction.String())
}
func fmtTwo(s string) string {
	if len(s) == 1 {
		return "0" + s
	}
	return s
}
func exactRate(v, elapsed any) float64 {
	b, _ := new(big.Int).SetString(text(v), 10)
	n, _ := new(big.Int).SetString(text(elapsed), 10)
	x := new(big.Rat).SetFrac(b, n)
	x.Mul(x, big.NewRat(1_000_000_000, 1))
	f, _ := x.Float64()
	return f
}

var tableBodyRE = regexp.MustCompile(`(?s)<tbody>(.*?)</tbody>`)
var tableRowRE = regexp.MustCompile(`(?s)<tr>(.*?)</tr>`)
var tableCellRE = regexp.MustCompile(`(?s)<t[dh](?:\s[^>]*)?>(.*?)</t[dh]>`)
var stripTagsRE = regexp.MustCompile(`<[^>]*>`)
var receivedLineRE = regexp.MustCompile(`<line class="received-line" x1="([^"]+)" x2="([^"]+)" y1="([^"]+)" y2="([^"]+)"></line>`)
var sentLineRE = regexp.MustCompile(`<line class="sent-line" x1="([^"]+)" x2="([^"]+)" y1="([^"]+)" y2="([^"]+)"></line>`)

func displayedTime(v any) string {
	return timeValue(v).UTC().Format("2006-01-02 15:04:05.999999999 UTC")
}
func pairCells(v any) []string {
	if v == nil {
		return []string{"Unavailable", "Unavailable"}
	}
	m := obj(v)
	return []string{text(m["received_bytes"]), text(m["sent_bytes"])}
}

var axisLineRE = regexp.MustCompile(`<line class="chart-axis" ([^>]+)></line>`)
var axisAttributeRE = regexp.MustCompile(`(x1|x2|y1|y2)="([^"]+)"`)

func plotBounds(body string) (left, right, top, bottom float64, ok bool) {
	lines := axisLineRE.FindAllStringSubmatch(body, -1)
	if len(lines) != 2 {
		return
	}
	axes := []map[string]float64{}
	for _, line := range lines {
		values := map[string]float64{}
		for _, attr := range axisAttributeRE.FindAllStringSubmatch(line[1], -1) {
			n, e := strconv.ParseFloat(attr[2], 64)
			if e != nil || math.IsNaN(n) || math.IsInf(n, 0) || n < 0 {
				return
			}
			if _, exists := values[attr[1]]; exists {
				return
			}
			values[attr[1]] = n
		}
		if len(values) != 4 {
			return
		}
		axes = append(axes, values)
	}
	vertical, horizontal := axes[0], axes[1]
	if vertical["x1"] != vertical["x2"] || horizontal["y1"] != horizontal["y2"] || vertical["x1"] != horizontal["x1"] || vertical["y2"] != horizontal["y1"] {
		return
	}
	left, right, top, bottom = horizontal["x1"], horizontal["x2"], vertical["y1"], vertical["y2"]
	ok = right > left && bottom > top
	return
}
func historyHTML(data []byte, v object) bool {
	return historyWindowHTML(data, v, time.Time{}, time.Time{})
}
func historyWindowHTML(data []byte, v object, requestedStart, requestedEnd time.Time) bool {
	points, e := history(v, text(obj(v["history"])["interface"]), generation(v))
	if e != nil {
		return false
	}
	body := string(data)
	if !safeHTMLScripts(data) || htmlGeneration(data) != generation(v) {
		return false
	}
	at := strings.Index(body, `aria-label="Traffic history data"`)
	if at < 0 {
		return false
	}
	table := tableBodyRE.FindStringSubmatch(body[at:])
	if len(table) != 2 {
		return false
	}
	rows := tableRowRE.FindAllStringSubmatch(table[1], -1)
	if len(rows) != len(points) {
		return false
	}
	start, end := timeValue(points[0]["counter_completed"]), timeValue(points[0]["counter_completed"])
	for _, point := range points {
		t := timeValue(point["counter_completed"])
		if t.Before(start) {
			start = t
		}
		if t.After(end) {
			end = t
		}
	}
	if !requestedStart.IsZero() || !requestedEnd.IsZero() {
		start, end = requestedStart, requestedEnd
	}
	maximum := 1.0
	intervals := []int{}
	for i, p := range points {
		t := timeValue(p["counter_completed"])
		if i > 0 && continuousPair(points[i-1], p) && timeValue(points[i-1]["counter_completed"]).Before(end) && t.After(start) {
			intervals = append(intervals, i)
			d := obj(p["delta"])
			maximum = math.Max(maximum, math.Max(exactRate(d["received_bytes"], d["elapsed_ns"]), exactRate(d["sent_bytes"], d["elapsed_ns"])))
		}
		cells := tableCellRE.FindAllStringSubmatch(rows[i][1], -1)
		if len(cells) != 12 && len(cells) != 13 {
			return false
		}
		continuity := text(p["continuity"])
		rx, tx := "Unavailable", "Unavailable"
		if i > 0 && continuousPair(points[i-1], p) {
			d := obj(p["delta"])
			rx = roundedRate(text(d["received_bytes"]), text(d["elapsed_ns"]))
			tx = roundedRate(text(d["sent_bytes"]), text(d["elapsed_ns"]))
		} else {
			continuity += "\nRate unavailable"
		}
		expected := []string{displayedTime(p["counter_started"]) + "\nto " + displayedTime(p["counter_completed"]), continuity, text(p["counter_status"]) + " / " + text(p["interface_status"])}
		expected = append(expected, pairCells(p["totals"])...)
		expected = append(expected, pairCells(p["delta"])...)
		elapsed := "Unavailable"
		if p["delta"] != nil {
			elapsed = text(obj(p["delta"])["elapsed_ns"])
		}
		expected = append(expected, elapsed, rx, tx)
		source := text(p["generation"])
		if len(cells) == 13 {
			inside := !t.Before(start) && !t.After(end)
			label, scope := "Inspect source without window", "Outside selected window"
			if inside {
				label, scope = "Inspect source interval", "In window; rate unavailable"
			}
			if i > 0 && continuousPair(points[i-1], p) {
				left := timeValue(points[i-1]["counter_completed"])
				if !left.Before(start) && !t.After(end) {
					scope = "Included whole interval"
				} else if left.Before(end) && t.After(start) {
					scope = "Partial boundary interval; excluded from summary"
				}
			}
			link := url.Values{"interface": {text(obj(v["history"])["interface"])}, "generation": {generation(v)}, "interval": {source}}
			if (!requestedStart.IsZero() || !requestedEnd.IsZero()) && inside {
				link.Set("start", start.Format(time.RFC3339Nano))
				link.Set("end", end.Format(time.RFC3339Nano))
			}
			if !strings.Contains(cells[10][1], `href="`+html.EscapeString("/traffic?"+link.Encode())+`"`) {
				return false
			}
			expected = append(expected, source+"\n"+label, scope)
		} else {
			expected = append(expected, source)
		}
		expected = append(expected, displayedTime(p["interface_started"])+"\nto "+displayedTime(p["interface_completed"]))
		for j, cell := range cells {
			got := html.UnescapeString(stripTagsRE.ReplaceAllString(strings.ReplaceAll(cell[1], "<br>", "\n"), ""))
			if got != expected[j] {
				return false
			}
		}
	}
	rx, tx := receivedLineRE.FindAllStringSubmatch(body, -1), sentLineRE.FindAllStringSubmatch(body, -1)
	if len(rx) != len(intervals) || len(tx) != len(intervals) {
		return false
	}
	if len(intervals) == 0 {
		return !strings.Contains(body, "<svg") && strings.Contains(body, "No continuous intervals")
	}
	if !strings.Contains(body, `role="img" aria-labelledby="traffic-title traffic-description"`) {
		return false
	}
	left, right, top, bottom, ok := plotBounds(body)
	if !ok {
		return false
	}
	span := end.Sub(start).Seconds()
	if span <= 0 {
		return false
	}
	for j, i := range intervals {
		p, d := points[i], obj(points[i]["delta"])
		from, to := timeValue(points[i-1]["counter_completed"]), timeValue(p["counter_completed"])
		if from.Before(start) {
			from = start
		}
		if to.After(end) {
			to = end
		}
		x1 := left + (right-left)*from.Sub(start).Seconds()/span
		x2 := left + (right-left)*to.Sub(start).Seconds()/span
		for k, line := range [][]string{rx[j], tx[j]} {
			key := "received_bytes"
			if k == 1 {
				key = "sent_bytes"
			}
			y := bottom - (bottom-top)*exactRate(d[key], d["elapsed_ns"])/maximum
			for n, want := range []float64{x1, x2, y, y} {
				value, e := strconv.ParseFloat(line[n+1], 64)
				if e != nil || math.IsNaN(value) || math.IsInf(value, 0) || math.Abs(value-want) > 0.006 {
					return false
				}
			}
		}
	}
	return true
}
