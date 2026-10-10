// SPDX-License-Identifier: BSD-3-Clause
// Public-only checks; no Core implementation packages or wire structs.
package main

import (
	"fmt"
	"net/http"
	"reflect"
)

func qualifyServices(client *http.Client, endpoint, token, control, directory, selected string, native, fixture bool) error {
	const path = "/api/v1/observations/current/services"
	v, err := cli(control, directory, endpoint, true, "--generation", selected, "services")
	if err != nil || generation(v) != selected || v["scope"] != "host-process-names" || len(v) != 5 {
		return failure
	}
	s := object(v["section"])
	if native {
		rows, ok := v["items"].([]any)
		names := []string{"dhcpd", "dhcpleased", "iked", "nsd", "ntpd", "rad", "relayd", "slaacd", "sshd", "syslogd", "unbound", "unwind"}
		if !ok || len(rows) != 12 || s["state"] != "ready" || s["latest_status"] != "ready" || s["count"] != float64(12) {
			return failure
		}
		total := float64(0)
		for i, value := range rows {
			row := object(value)
			observed, okO := row["observed_processes"].(float64)
			stopped, okT := row["stopped_processes"].(float64)
			zombie, okZ := row["zombie_processes"].(float64)
			if len(row) != 7 || row["name"] != names[i] || row["health"] != "unknown" || row["enabled"] != "unknown" || !okO || !okT || !okZ || observed < 0 || observed > 16384 || stopped < 0 || zombie < 0 || stopped+zombie > observed || observed != float64(uint32(observed)) || stopped != float64(uint32(stopped)) || zombie != float64(uint32(zombie)) {
				return failure
			}
			presence := "not-observed"
			if observed > 0 {
				presence = "observed"
			}
			if row["presence"] != presence {
				return failure
			}
			total += observed
			if fixture && names[i] == "relayd" && (observed != 4 || stopped != 1 || zombie != 1) {
				return failure
			}
		}
		if total > 16384 {
			return failure
		}
	} else if v["items"] != nil || s["state"] != "missing" || s["latest_status"] != "unsupported" || s["count"] != nil {
		return failure
	}
	for n := 0; n < 3; n++ {
		again, err := historyHTTP(client, endpoint, token, path+"?generation="+selected, "GET", 200)
		if err != nil || !reflect.DeepEqual(again["items"], v["items"]) || !reflect.DeepEqual(again["section"], v["section"]) || generation(again) != selected {
			return failure
		}
	}
	for _, query := range []string{"?limit=1", "?name=sshd", "?pid=1", "?probe=1", "?generation=", "?generation=" + selected + "&generation=" + selected} {
		if _, err := historyHTTP(client, endpoint, token, path+query, "GET", 400); err != nil {
			return failure
		}
	}
	fmt.Println("PASS services-cache-api-cli-and-fixture")
	return nil
}
