// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"encoding/base64"
	"encoding/json"
	"html"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var ruleKeys = []string{"evaluations", "packets_in", "bytes_in", "packets_out", "bytes_out", "state_creations"}

func ruleFixtures() (map[string][]byte, error) {
	data, e := publicFixtures.ReadFile("fixtures/pf-rules-v1-examples.json")
	var packet []struct {
		Name     string
		Response json.RawMessage
	}
	if e != nil || json.Unmarshal(data, &packet) != nil || len(packet) != 6 {
		return nil, errContract
	}
	out := map[string][]byte{}
	for _, f := range packet {
		if _, ok := out[f.Name]; ok {
			return nil, errContract
		}
		out[f.Name] = f.Response
	}
	return out, nil
}
func ruleMetadata(v object, selected string) bool {
	if !observation(v, selected) || !section(v["section"]) {
		return false
	}
	s := obj(v["section"])
	for _, key := range []string{"scope", "scanned"} {
		if _, ok := v[key]; !ok {
			return false
		}
	}
	if timeValue(s["attempt_started"]).After(timeValue(s["attempt_completed"])) || timeValue(s["attempt_completed"]).After(timeValue(obj(v["observation"])["completed"])) {
		return false
	}
	if s["count"] == nil {
		return s["state"] == "missing" && s["latest_status"] != "ready" && v["scope"] == nil && v["scanned"] == nil
	}
	count, cok := integer(s["count"], 512)
	scanned, sok := integer(v["scanned"], 4096)
	if !cok || !sok || count > scanned || v["scope"] != "main-labelled-only" || timeValue(s["facts_started"]).After(timeValue(s["facts_completed"])) || timeValue(s["facts_completed"]).After(timeValue(s["attempt_completed"])) {
		return false
	}
	if s["state"] == "ready" {
		return s["latest_status"] == "ready" && s["facts_started"] == s["attempt_started"] && s["facts_completed"] == s["attempt_completed"]
	}
	return s["state"] == "stale" // Age can make facts stale even after a successful attempt.
}
func ruleCursor(value, generation string) (int, int, bool) {
	data, e := base64.RawURLEncoding.Strict().DecodeString(value)
	if e != nil || len(value) > 216 || base64.RawURLEncoding.EncodeToString(data) != value {
		return 0, 0, false
	}
	p := strings.Split(string(data), "~")
	if len(p) != 4 || p[0] != "/pf-rules" || p[1] != generation || !validGeneration(generation) {
		return 0, 0, false
	}
	o, e1 := strconv.Atoi(p[2])
	l, e2 := strconv.Atoi(p[3])
	return o, l, e1 == nil && e2 == nil && o > 0 && o <= 512 && l > 0 && l <= 500 && strconv.Itoa(o) == p[2] && strconv.Itoa(l) == p[3]
}
func rulePage(v object, selected string) ([]object, string, error) {
	if !ruleMetadata(v, selected) {
		return nil, "", errContract
	}
	p, s := obj(v["page"]), obj(v["section"])
	if p == nil {
		return nil, "", errContract
	}
	for _, k := range []string{"items", "total", "next_cursor"} {
		if _, ok := p[k]; !ok {
			return nil, "", errContract
		}
	}
	offset, ok := integer(p["offset"], 512)
	limit, lok := integer(p["limit"], 500)
	if !ok || !lok || limit == 0 {
		return nil, "", errContract
	}
	if s["count"] == nil {
		if offset != 0 || p["total"] != nil || p["items"] != nil || p["next_cursor"] != nil {
			return nil, "", errContract
		}
		return nil, "", nil
	}
	total, tok := integer(p["total"], 512)
	items, iok := p["items"].([]any)
	if !tok || p["total"] != s["count"] || !iok || offset > total || len(items) != min(limit, total-offset) {
		return nil, "", errContract
	}
	rows := make([]object, 0, len(items))
	previous := -1
	for _, value := range items {
		r := obj(value)
		number, nok := integer(r["number"], 4095)
		label, lok := r["label"].(string)
		if !nok || number <= previous || !lok || len(label) == 0 || len(label) > 63 || !utf8.ValidString(label) {
			return nil, "", errContract
		}
		for _, c := range label {
			if unicode.IsControl(c) {
				return nil, "", errContract
			}
		}
		for _, key := range ruleKeys {
			if !decimal(r[key]) {
				return nil, "", errContract
			}
		}
		previous = number
		rows = append(rows, r)
	}
	if offset+len(rows) == total {
		if p["next_cursor"] != nil {
			return nil, "", errContract
		}
		return rows, "", nil
	}
	cursor, ok := p["next_cursor"].(string)
	next, size, valid := ruleCursor(cursor, generation(v))
	if !ok || !valid || next != offset+len(rows) || size != limit {
		return nil, "", errContract
	}
	return rows, cursor, nil
}

// Parse exactly one numbered pfctl label line. Labels may contain whitespace;
// the fixed eight numeric columns are read from the right, with checked sums.
func ruleOracleLine(data []byte, number int) (object, bool) {
	if len(data) == 0 || len(data) > 8192 || number < 0 || number >= 4096 || !utf8.Valid(data) {
		return nil, false
	}
	line := strings.TrimSuffix(string(data), "\n")
	if strings.ContainsAny(line, "\r\n") {
		return nil, false
	}
	fields := strings.Fields(line)
	if len(fields) < 9 {
		return nil, false
	}
	label := strings.Join(fields[:len(fields)-8], " ")
	values := make([]uint64, 8)
	for i, value := range fields[len(fields)-8:] {
		n, e := strconv.ParseUint(value, 10, 64)
		if e != nil || strconv.FormatUint(n, 10) != value {
			return nil, false
		}
		values[i] = n
	}
	if values[3] > math.MaxUint64-values[5] || values[4] > math.MaxUint64-values[6] || values[1] != values[3]+values[5] || values[2] != values[4]+values[6] {
		return nil, false
	}
	row := object{"number": json.Number(strconv.Itoa(number)), "label": label}
	for i, index := range []int{0, 3, 4, 5, 6, 7} {
		row[ruleKeys[i]] = strconv.FormatUint(values[index], 10)
	}
	return row, true
}

// pfctl also prints the two source-tracking headings on this native profile.
// Admit only those fixed headings/blank lines and exactly one numeric rule row.
func ruleOracleText(data []byte, number int) (object, bool) {
	if len(data) == 0 || len(data) > 8192 || !utf8.Valid(data) || strings.ContainsRune(string(data), '\r') {
		return nil, false
	}
	lines := strings.Split(string(data), "\n")
	if len(lines) > 16 {
		return nil, false
	}
	var found object
	for _, line := range lines {
		normalized := strings.Join(strings.Fields(line), " ")
		switch normalized {
		case "", "ID USE/LIMIT RATE/SECS ADMIT HARDLIM RATELIM", "ID USE/ADDRS LIMIT RATE/SECS ADMIT ADDRLIM HARDLIM RATELIM":
			continue
		}
		r, ok := ruleOracleLine([]byte(line), number)
		if !ok || found != nil {
			return nil, false
		}
		found = r
	}
	return found, found != nil
}
func ruleBracket(before, actual, after []object) bool {
	if len(actual) == 0 || len(before) != len(actual) || len(after) != len(actual) {
		return false
	}
	for i, r := range actual {
		for _, key := range []string{"number", "label"} {
			if r[key] != before[i][key] || r[key] != after[i][key] {
				return false
			}
		}
		for _, key := range ruleKeys {
			if !decimal(r[key]) || !decimal(before[i][key]) || !decimal(after[i][key]) {
				return false
			}
			lo, _ := strconv.ParseUint(text(before[i][key]), 10, 64)
			got, _ := strconv.ParseUint(text(r[key]), 10, 64)
			hi, _ := strconv.ParseUint(text(after[i][key]), 10, 64)
			if lo > got || got > hi {
				return false
			}
		}
	}
	return true
}

var ruleRegionRE = regexp.MustCompile(`(?s)<section class="section" aria-label="Labelled rule observation">(.*?)</section>`)
var ruleTableRE = regexp.MustCompile(`(?s)<div class="table-scroll" role="region" aria-label="Labelled rule counters" tabindex="0"><table>(.*?)</table></div>`)
var ruleBodyRE = regexp.MustCompile(`(?s)<tbody>(.*?)</tbody>`)
var ruleRowRE = regexp.MustCompile(`(?s)<tr>(.*?)</tr>`)
var ruleValueRE = regexp.MustCompile(`(?s)<(?:th|td)\b[^>]*>(.*?)</(?:th|td)>`)
var rulePaginationRE = regexp.MustCompile(`(?s)<div class="pagination">(.*?)</div>`)

func ruleHTML(data []byte, v object) bool {
	rows, next, e := rulePage(v, generation(v))
	if e != nil || !safeHTMLScripts(data) || htmlGeneration(data) != generation(v) {
		return false
	}
	regions, tables := ruleRegionRE.FindAllSubmatch(data, -1), ruleTableRE.FindAllSubmatch(data, -1)
	if len(regions) != 1 || len(tables) != 1 {
		return false
	}
	body := string(regions[0][1])
	s := obj(v["section"])
	for _, phrase := range []string{"Only labelled rows", "Unlabelled rules and nested anchors", "not rates", "may change or repeat across reloads"} {
		if !strings.Contains(body, phrase) {
			return false
		}
	}
	if !strings.Contains(body, `<span class="badge">`+html.EscapeString(text(s["state"]))+`</span>`) || s["state"] == "stale" && !strings.Contains(body, "retained rule readings") {
		return false
	}
	display := func(v any) string {
		if v == nil {
			return "Unavailable"
		}
		if n, ok := v.(json.Number); ok {
			return string(n)
		}
		return text(v)
	}
	want := map[string]string{"Observation scope": display(v["scope"]), "Labelled rows": display(s["count"]), "Main rows scanned (including unlabelled)": display(v["scanned"]), "Latest collection result": text(s["latest_status"]), "Latest attempt started": ruleDisplayedTime(s["attempt_started"]), "Latest attempt completed": ruleDisplayedTime(s["attempt_completed"]), "Facts started": "Unavailable", "Facts completed": "Unavailable"}
	p := obj(v["page"])
	pageText := `<span>Offset ` + display(p["offset"]) + ` · Page limit ` + display(p["limit"]) + ` · Known rows ` + display(p["total"]) + `</span>`
	if next != "" {
		pageText += `<a href="/access/rules?cursor=` + next + `">Next page →</a>`
	}
	pagination := rulePaginationRE.FindAllSubmatch(data, -1)
	if len(pagination) != 1 || string(pagination[0][1]) != pageText {
		return false
	}
	if s["count"] != nil {
		want["Facts started"], want["Facts completed"] = ruleDisplayedTime(s["facts_started"]), ruleDisplayedTime(s["facts_completed"])
	}
	cells := pfCellRE.FindAllStringSubmatch(body, -1)
	if len(cells) != len(want) {
		return false
	}
	for _, c := range cells {
		k := html.UnescapeString(stripTagsRE.ReplaceAllString(c[1], ""))
		val := html.UnescapeString(stripTagsRE.ReplaceAllString(c[2], ""))
		expected, ok := want[k]
		if !ok || val != expected {
			return false
		}
		delete(want, k)
	}
	tableBody := ruleBodyRE.FindAllSubmatch(tables[0][1], -1)
	if len(tableBody) != 1 {
		return false
	}
	htmlRows := ruleRowRE.FindAllSubmatch(tableBody[0][1], -1)
	if len(rows) == 0 {
		message := "No labelled rules returned."
		if s["count"] == nil {
			message = "Rule facts unavailable. No zero totals are inferred."
		}
		return len(htmlRows) == 1 && string(htmlRows[0][1]) == `<td colspan="8">`+message+`</td>`
	}
	if len(htmlRows) != len(rows) {
		return false
	}
	for i, r := range rows {
		cells := ruleValueRE.FindAllStringSubmatch(string(htmlRows[i][1]), -1)
		if len(cells) != 8 {
			return false
		}
		expected := []string{string(r["number"].(json.Number)), text(r["label"])}
		for _, key := range ruleKeys {
			expected = append(expected, text(r[key]))
		}
		for j, c := range cells {
			if c[1] != html.EscapeString(expected[j]) {
				return false
			}
		}
	}
	return true
}

func ruleDisplayedTime(v any) string {
	if timeValue(v).IsZero() {
		return "Unavailable"
	}
	return displayedTime(v)
}

var ruleAsOfRE = regexp.MustCompile(`View as of (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d{1,9})? UTC)(?: · Collecting a new observation)?`)

// Live reads have separate as_of/collecting metadata. Everything else in the selected
// full/fragment workspace must agree; fixed synthetic fixtures remain exact.
func ruleWorkspaceParity(full, part []byte) bool {
	a, b := ruleAsOfRE.FindAllSubmatch(full, -1), ruleAsOfRE.FindAllSubmatch(part, -1)
	if len(a) != 1 || len(b) != 1 {
		return false
	}
	first, e := time.Parse("2006-01-02 15:04:05.999999999 UTC", string(a[0][1]))
	second, e2 := time.Parse("2006-01-02 15:04:05.999999999 UTC", string(b[0][1]))
	if e != nil || e2 != nil || second.Before(first) || second.Sub(first) > 30*time.Second {
		return false
	}
	return workspaceParity(ruleAsOfRE.ReplaceAll(full, []byte("View as of {request time}")), ruleAsOfRE.ReplaceAll(part, []byte("View as of {request time}")))
}
