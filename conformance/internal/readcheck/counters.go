// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"bytes"
	"encoding/json"
	"html"
	"net/url"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type kernelCounter struct {
	Name           string
	Index, MTU     int
	Received, Sent uint64
}

func counterName(s string) bool { return len(s) < 16 && routeName(s) }

// This private frame belongs to the original base-C disposable oracle, not Core.
func counterOracle(data []byte) ([]kernelCounter, bool) {
	if len(data) > 2<<20 || !bytes.HasSuffix(data, []byte("\n")) {
		return nil, false
	}
	lines := strings.Split(string(data), "\n")
	if len(lines) < 4 || len(lines) > 4099 || lines[0] != "ARXWALL-COUNTERS-1" || lines[len(lines)-1] != "" {
		return nil, false
	}
	end := strings.Split(lines[len(lines)-2], "\t")
	if len(end) != 2 || end[0] != "END" {
		return nil, false
	}
	count, ok := routeUnsigned(end[1], 16)
	if !ok || count == 0 || count > 4096 || int(count) != len(lines)-3 {
		return nil, false
	}
	rows := make([]kernelCounter, 0, int(count))
	names, indices := map[string]bool{}, map[uint64]bool{}
	for _, line := range lines[1 : len(lines)-2] {
		if len(line) > 128 {
			return nil, false
		}
		fields := strings.Split(line, "\t")
		if len(fields) != 5 || !counterName(fields[0]) {
			return nil, false
		}
		index, a := routeUnsigned(fields[1], 16)
		mtu, b := routeUnsigned(fields[2], 32)
		received, c := routeUnsigned(fields[3], 64)
		sent, d := routeUnsigned(fields[4], 64)
		if !a || !b || !c || !d || index == 0 || names[fields[0]] || indices[index] {
			return nil, false
		}
		names[fields[0]], indices[index] = true, true
		rows = append(rows, kernelCounter{fields[0], int(index), int(mtu), received, sent})
	}
	return rows, true
}

func publicCounter(row object) (kernelCounter, bool) {
	mtu, ok := integer(row["mtu"], 1<<32-1)
	if !counterName(text(row["name"])) || !ok || !decimal(row["received_bytes"]) || !decimal(row["sent_bytes"]) {
		return kernelCounter{}, false
	}
	received, _ := strconv.ParseUint(text(row["received_bytes"]), 10, 64)
	sent, _ := strconv.ParseUint(text(row["sent_bytes"]), 10, 64)
	return kernelCounter{Name: text(row["name"]), MTU: mtu, Received: received, Sent: sent}, true
}

func counterBracket(before, after []kernelCounter, public []object) bool {
	if len(before) == 0 || len(before) != len(after) || len(before) != len(public) {
		return false
	}
	left, right := map[string]kernelCounter{}, map[string]kernelCounter{}
	indices := map[int]bool{}
	for _, row := range before {
		if !counterName(row.Name) || row.Index <= 0 || row.MTU < 0 || indices[row.Index] {
			return false
		}
		if _, exists := left[row.Name]; exists {
			return false
		}
		left[row.Name], indices[row.Index] = row, true
	}
	for _, row := range after {
		initial, exists := left[row.Name]
		if _, duplicate := right[row.Name]; duplicate || !exists || row.Index != initial.Index || row.MTU != initial.MTU || row.Received < initial.Received || row.Sent < initial.Sent {
			return false
		}
		right[row.Name] = row
	}
	seen := map[string]bool{}
	for _, row := range public {
		actual, ok := publicCounter(row)
		a, present := left[actual.Name]
		b := right[actual.Name]
		if !ok || !present || seen[actual.Name] || actual.MTU != a.MTU || actual.Received < a.Received || actual.Received > b.Received || actual.Sent < a.Sent || actual.Sent > b.Sent {
			return false
		}
		seen[actual.Name] = true
	}
	return true // Matching observed clues do not prove interface lifetime.
}

func counterInterval(section object, beforeEnd, afterStart time.Time) bool {
	start, end := timeValue(section["facts_started"]), timeValue(section["facts_completed"])
	return section["state"] == "ready" && section["latest_status"] == "ready" && !start.IsZero() && !end.IsZero() &&
		!start.Before(beforeEnd) && !end.Before(start) && !end.After(afterStart) &&
		reflect.DeepEqual(section["facts_started"], section["attempt_started"]) && reflect.DeepEqual(section["facts_completed"], section["attempt_completed"])
}

func sameCounterPage(a, b object) bool {
	if _, _, e := page(a, "counters", generation(a)); e != nil {
		return false
	}
	if _, _, e := page(b, "counters", generation(a)); e != nil {
		return false
	}
	for _, key := range []string{"section", "page"} {
		if !reflect.DeepEqual(a[key], b[key]) {
			return false
		}
	}
	for _, key := range []string{"started", "completed", "routing_table", "stopped"} {
		if !reflect.DeepEqual(obj(a["observation"])[key], obj(b["observation"])[key]) {
			return false
		}
	}
	return true
}

var counterTableRE = regexp.MustCompile(`(?s)<div class="table-scroll" role="region" aria-label="Interface counters" tabindex="0"><table>(.*?)</table></div>`)

func counterHTML(data []byte, value object) bool {
	rows, _, e := page(value, "counters", generation(value))
	if e != nil || !safeHTMLScripts(data) || htmlGeneration(data) != generation(value) {
		return false
	}
	tables := counterTableRE.FindAllSubmatch(data, -1)
	if len(tables) != 1 || bytes.Contains(tables[0][1], []byte("<table")) || bytes.Contains(tables[0][1], []byte("</table>")) {
		return false
	}
	bodies := tableBodyRE.FindAllSubmatch(tables[0][1], -1)
	if len(bodies) != 1 {
		return false
	}
	htmlRows := tableRowRE.FindAllSubmatch(bodies[0][1], -1)
	if len(rows) == 0 {
		message := "Counter facts unavailable."
		if obj(value["page"])["total"] != nil {
			message = "No counters returned."
		}
		return len(htmlRows) == 1 && string(htmlRows[0][1]) == `<td colspan="5">`+message+`</td>`
	}
	if len(htmlRows) != len(rows) {
		return false
	}
	for i, row := range rows {
		if _, ok := publicCounter(row); !ok {
			return false
		}
		want := []string{html.EscapeString(text(row["name"])), text(row["received_bytes"]), text(row["sent_bytes"]), string(row["mtu"].(json.Number)),
			`<a href="/traffic?interface=` + html.EscapeString(text(row["name"])) + `&amp;generation=` + generation(value) + `">View ` + html.EscapeString(text(row["name"])) + ` history</a>`}
		cells := tableCellRE.FindAllStringSubmatch(string(htmlRows[i][1]), -1)
		if len(cells) != len(want) {
			return false
		}
		for j, cell := range cells {
			if cell[1] != want[j] {
				return false
			}
		}
	}
	return true
}

func (s *suite) counterSnapshot() ([]kernelCounter, time.Time, time.Time, error) {
	start := time.Now().UTC()
	data, ok := command(s.ctx, "/home/arxwall-conformance/counter-oracle")
	end := time.Now().UTC()
	rows, valid := counterOracle(data)
	if !ok || !valid {
		return nil, start, end, errContract
	}
	return rows, start, end, nil
}

func (s *suite) nativeCounters(a, b *client, directory string) (err error) {
	stage := s.stage
	defer func() {
		if err == nil {
			s.stage = stage
		}
	}()
	s.stage = stage + "/previous-generation"
	previous, e := api(a, s.ctx, "/api/v1/observations/current", 200)
	if e != nil || !summary(previous) {
		return errContract
	}
	s.stage = stage + "/before-kernel-read"
	before, _, beforeEnd, e := s.counterSnapshot()
	if e != nil {
		return e
	}
	s.stage = stage + "/fresh-generation"
	v, e := s.nextObservation(a, generation(previous))
	if e != nil {
		return e
	}
	s.stage = stage + "/source-count"
	count, ok := integer(obj(v["counters"])["count"], 4096)
	if !ok || count == 0 {
		return errContract
	}
	id := generation(v)
	query := url.Values{"generation": {id}, "limit": {"1"}}
	allRows := []object{}
	seen := map[string]bool{}
	for offset := 0; offset < 4096; offset++ {
		path := "/api/v1/observations/current/counters?" + query.Encode()
		s.stage = stage + "/api-page"
		value, e := api(a, s.ctx, path, 200)
		if e != nil || !reflect.DeepEqual(value["section"], v["counters"]) {
			return errContract
		}
		rows, next, e := page(value, "counters", id)
		if e != nil || len(rows) != 1 || obj(value["page"])["offset"] != json.Number(strconv.Itoa(offset)) || obj(value["page"])["limit"] != json.Number("1") {
			return errContract
		}
		args := []string{"--generation", id, "--limit", "1", "counters"}
		if query.Get("cursor") != "" {
			args = []string{"--cursor", query.Get("cursor"), "counters"}
		}
		s.stage = stage + "/cli-page"
		cli, e := s.cli(directory, strings.TrimPrefix(a.base, "http://"), true, args...)
		if e != nil || !sameCounterPage(value, cli) {
			return errContract
		}
		s.stage = stage + "/html-page"
		browserPath := "/traffic?" + query.Encode()
		full, e := b.get(s.ctx, browserPath)
		part, e2 := b.fragment(s.ctx, browserPath)
		if e != nil || e2 != nil || full.status != 200 || part.status != 200 || !workspaceFragment(part) || !counterHTML(full.body, value) || !counterHTML(part.body, value) {
			return errContract
		}
		s.stage = stage + "/pinned-replay"
		replay, e := api(a, s.ctx, path, 200)
		if e != nil || !sameCounterPage(value, replay) {
			return errContract
		}
		allRows = append(allRows, rows...)
		if next == "" {
			s.stage = stage + "/after-kernel-read"
			after, afterStart, _, e := s.counterSnapshot()
			if e != nil || len(allRows) != count {
				return errContract
			}
			s.stage = stage + "/collection-interval"
			if !counterInterval(obj(v["counters"]), beforeEnd, afterStart) {
				return errContract
			}
			s.stage = stage + "/kernel-bracket"
			if !counterBracket(before, after, allRows) {
				return errContract
			}
			s.report.CounterRows = count
			return nil
		}
		if seen[next] {
			return errContract
		}
		seen[next] = true
		query = url.Values{"cursor": {next}}
	}
	return errContract
}
