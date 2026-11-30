// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"bytes"
	"encoding/json"
	"strconv"
	"unicode"
	"unicode/utf8"
)

const workerFrameLimit = 512 * 1024
const emptyWorkerFrame = `{"version":1,"rules":{"scope":"main-labelled-only","scanned":0,"counters":[]}}`

// This independent wire representation imports no product decoder or native
// bindings. Successful exit, EOF and independently resolved cleanup are separate.
type workerRow struct {
	Number         uint32 `json:"number"`
	Label          string `json:"label"`
	Evaluations    uint64 `json:"evaluations"`
	PacketsIn      uint64 `json:"packets_in"`
	BytesIn        uint64 `json:"bytes_in"`
	PacketsOut     uint64 `json:"packets_out"`
	BytesOut       uint64 `json:"bytes_out"`
	StateCreations uint64 `json:"state_creations"`
}

type workerFrame struct {
	Version int `json:"version"`
	Rules   struct {
		Scope    string      `json:"scope"`
		Scanned  uint32      `json:"scanned"`
		Counters []workerRow `json:"counters"`
	} `json:"rules"`
}

func workerRows(data []byte) ([]object, bool) {
	if len(data) == 0 || len(data) > workerFrameLimit || !utf8.Valid(data) {
		return nil, false
	}
	var f workerFrame
	if json.Unmarshal(data, &f) != nil || f.Version != 1 || f.Rules.Scope != "main-labelled-only" || f.Rules.Scanned != 5 || len(f.Rules.Counters) != 3 {
		return nil, false
	}
	canonical, e := json.Marshal(f)
	if e != nil || !bytes.Equal(canonical, data) {
		return nil, false
	}
	rows := make([]object, 0, 3)
	for i, r := range f.Rules.Counters {
		if r.Number != uint32(i+1) || r.Label != []string{"echo traffic", "same label", "same label"}[i] || len(r.Label) > 63 {
			return nil, false
		}
		for _, c := range r.Label {
			if unicode.IsControl(c) {
				return nil, false
			}
		}
		row := object{"number": json.Number(strconv.Itoa(int(r.Number))), "label": r.Label}
		for j, n := range []uint64{r.Evaluations, r.PacketsIn, r.BytesIn, r.PacketsOut, r.BytesOut, r.StateCreations} {
			row[ruleKeys[j]] = strconv.FormatUint(n, 10)
		}
		rows = append(rows, row)
	}
	return rows, true
}

// No discovered PID is ever signalled. The reserved UID must be wholly absent
// before another launch or before accepting any worker result.
func workerUIDAbsent(data []byte) bool {
	if len(data) == 0 || len(data) > 2<<20 || !utf8.Valid(data) {
		return false
	}
	seen := map[int]bool{}
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte{'\n'}) {
		fields := bytes.Fields(line)
		if len(fields) != 5 {
			return false
		}
		values := [5]int{}
		for i, field := range fields {
			n, e := strconv.Atoi(string(field))
			if e != nil || n < 0 || strconv.Itoa(n) != string(field) {
				return false
			}
			values[i] = n
		}
		if values[0] < 1 || seen[values[0]] {
			return false
		}
		seen[values[0]] = true
		// Check all real/effective identity columns, not merely the command name.
		for _, id := range values[1:] {
			if id == 32765 {
				return false
			}
		}
	}
	return len(seen) != 0
}
