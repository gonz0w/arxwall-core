// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

func ordinaryWindowFixtures(examples map[string][]byte) map[string][]byte {
	out := map[string][]byte{}
	for _, kind := range []string{"weighted", "identity-overlap", "reset-recovery"} {
		v, _ := decode(examples["zero-delta"])
		h := obj(v["history"])
		original := h["samples"].([]any)
		clone := func(value any) object {
			data, _ := json.Marshal(value)
			d := json.NewDecoder(bytes.NewReader(data))
			d.UseNumber()
			var p object
			if d.Decode(&p) != nil {
				panic("invalid owned fixture")
			}
			return p
		}
		baseline, first := clone(original[0]), clone(original[1])
		points := []any{baseline, first}
		origin := timeValue(baseline["counter_completed"])
		prefix := strings.Split(generation(v), ".")[0] + "."
		stamp := func(p object, offset time.Duration) {
			for _, k := range []string{"counter_started", "counter_completed", "interface_started", "interface_completed"} {
				p[k] = origin.Add(offset).Format(time.RFC3339Nano)
			}
		}
		switch kind {
		case "reset-recovery":
			// Keep the same interface through the drop and idle interval. Only
			// the explicitly missing generation separates the new lifetime.
			obj(baseline["totals"])["received_bytes"] = "100"
			obj(first["totals"])["received_bytes"] = "7"
			first["continuity"], first["delta"] = "counter-reset", nil
			idle := clone(original[1])
			stamp(idle, 20*time.Second)
			obj(idle["totals"])["received_bytes"] = "7"
			missing := clone(baseline)
			stamp(missing, 30*time.Second)
			missing["continuity"], missing["totals"], missing["identity"] = "interface-missing", nil, nil
			recreated := clone(original[0])
			stamp(recreated, 40*time.Second)
			obj(recreated["identity"])["index"] = json.Number("9")
			points = append(points, idle, missing, recreated)
		case "weighted":
			first["totals"] = object{"received_bytes": "10", "sent_bytes": "20"}
			first["delta"] = object{"received_bytes": "10", "sent_bytes": "20", "elapsed_ns": "10000000000"}
			next := clone(first)
			stamp(next, 30*time.Second)
			next["totals"] = object{"received_bytes": "70", "sent_bytes": "80"}
			next["delta"] = object{"received_bytes": "60", "sent_bytes": "60", "elapsed_ns": "20000000000"}
			points = append(points, next)
		case "identity-overlap":
			first["totals"] = object{"received_bytes": "18446744073709551615", "sent_bytes": "18446744073709551615"}
			first["delta"] = object{"received_bytes": "18446744073709551615", "sent_bytes": "18446744073709551615", "elapsed_ns": "10000000000"}
			changed := clone(baseline)
			stamp(changed, 5*time.Second)
			obj(changed["identity"])["index"] = json.Number("9")
			changed["continuity"] = "identity-changed"
			next := clone(first)
			stamp(next, 15*time.Second)
			obj(next["identity"])["index"] = json.Number("9")
			points = append(points, changed, next)
		}
		for i, value := range points {
			obj(value)["generation"] = prefix + strconv.Itoa(i+1)
		}
		h["samples"] = points
		obj(v["observation"])["generation"] = obj(points[len(points)-1])["generation"]
		obj(v["observation"])["completed"] = obj(points[len(points)-1])["counter_completed"]
		obj(v["observation"])["as_of"] = obj(v["observation"])["completed"]
		data, _ := json.Marshal(v)
		out["ordinary-window-"+kind] = data
	}
	return out
}
