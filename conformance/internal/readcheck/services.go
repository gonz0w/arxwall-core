// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"encoding/json"
	"reflect"
	"time"
)

var serviceNames = []string{"dhcpd", "dhcpleased", "iked", "nsd", "ntpd", "rad", "relayd", "slaacd", "sshd", "syslogd", "unbound", "unwind"}

const serviceResource = "/api/v1/observations/current/services"

type serviceCounts struct {
	Observed int `json:"observed_processes"`
	Stopped  int `json:"stopped_processes"`
	Zombie   int `json:"zombie_processes"`
}

// services uses public field names only. Native expectations come from our own
// KERN_PROC reader, rather than Core's parser, wire types or published vectors.
func services(v object, selected string) ([]serviceCounts, bool) {
	if len(v) != 5 || !observation(v, selected) || !section(v["section"]) || v["scope"] != "host-process-names" {
		return nil, false
	}
	s := obj(v["section"])
	if timeValue(s["attempt_started"]).After(timeValue(s["attempt_completed"])) || timeValue(s["attempt_completed"]).After(timeValue(obj(v["observation"])["completed"])) {
		return nil, false
	}
	if s["state"] == "missing" {
		return nil, v["items"] == nil && s["latest_status"] != "ready"
	}
	if s["count"] != json.Number("12") || timeValue(s["facts_started"]).After(timeValue(s["facts_completed"])) || timeValue(s["facts_completed"]).After(timeValue(s["attempt_completed"])) {
		return nil, false
	}
	if s["state"] == "ready" && (s["latest_status"] != "ready" || s["facts_started"] != s["attempt_started"] || s["facts_completed"] != s["attempt_completed"]) {
		return nil, false
	}
	raw, ok := v["items"].([]any)
	if !ok || len(raw) != 12 {
		return nil, false
	}
	rows := make([]serviceCounts, 12)
	total := 0
	for i, value := range raw {
		r := obj(value)
		if len(r) != 7 || r["name"] != serviceNames[i] || r["health"] != "unknown" || r["enabled"] != "unknown" {
			return nil, false
		}
		n, on := integer(r["observed_processes"], 16384)
		t, ot := integer(r["stopped_processes"], 16384)
		z, oz := integer(r["zombie_processes"], 16384)
		presence := "not-observed"
		if n > 0 {
			presence = "observed"
		}
		if !on || !ot || !oz || t+z > n || r["presence"] != presence {
			return nil, false
		}
		total += n
		rows[i] = serviceCounts{n, t, z}
	}
	return rows, total <= 16384
}
func sameServices(a, b object) bool {
	return generation(a) == generation(b) && reflect.DeepEqual(a["section"], b["section"]) && reflect.DeepEqual(a["items"], b["items"]) && a["scope"] == b["scope"]
}
func retainedServices(a, b object) bool {
	if !reflect.DeepEqual(a["items"], b["items"]) {
		return false
	}
	for _, key := range []string{"facts_started", "facts_completed", "count"} {
		if !reflect.DeepEqual(obj(a["section"])[key], obj(b["section"])[key]) {
			return false
		}
	}
	return timeValue(obj(a["section"])["attempt_started"]).After(timeValue(obj(b["section"])["facts_completed"]))
}

func serviceOracle(data []byte) ([]serviceCounts, bool) {
	v, e := decode(data)
	if e != nil || len(v) != 3 || v["kind"] != "independent-kern-proc-counts" {
		return nil, false
	}
	raw, ok := v["items"].([]any)
	if !ok || len(raw) != 12 {
		return nil, false
	}
	out := make([]serviceCounts, 12)
	total := 0
	for i, value := range raw {
		r := obj(value)
		n, on := integer(r["observed"], 16384)
		t, ot := integer(r["stopped"], 16384)
		z, oz := integer(r["zombie"], 16384)
		if len(r) != 4 || r["name"] != serviceNames[i] || !on || !ot || !oz || t+z > n {
			return nil, false
		}
		out[i] = serviceCounts{n, t, z}
		total += n
	}
	return out, total <= 16384
}

// Section timestamps use UTC instants; this oracle rejects a reversed interval.
func serviceAttemptDuration(v object) time.Duration {
	s := obj(v["section"])
	return timeValue(s["attempt_completed"]).Sub(timeValue(s["attempt_started"]))
}

// Only aggregate public counts may leave the disposable native fixture.
type ServiceCountEvidence struct {
	Name string `json:"name"`
	serviceCounts
}
