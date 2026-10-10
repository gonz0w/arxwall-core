// SPDX-License-Identifier: BSD-3-Clause
package management

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/gonz0w/arxwall-core/internal/inventory"
	"github.com/gonz0w/arxwall-core/internal/observation"
)

func serviceView(mixed, stale, missing bool) observation.View {
	at := time.Date(2026, 10, 10, 0, 0, 0, 0, time.UTC)
	v := fixtureView()
	b, _ := hex.DecodeString("0123456789abcdef0123456789abcdef")
	copy(v.ID.Context[:], b)
	v.Started, v.Completed, v.AsOf = at, at.Add(time.Second), at.Add(2*time.Second)
	rows := []inventory.Service{}
	for _, name := range []string{"dhcpd", "dhcpleased", "iked", "nsd", "ntpd", "rad", "relayd", "slaacd", "sshd", "syslogd", "unbound", "unwind"} {
		rows = append(rows, inventory.Service{Name: name})
	}
	if mixed {
		rows[4].ObservedProcesses, rows[4].StoppedProcesses, rows[4].ZombieProcesses = 2, 1, 1
		rows[8].ObservedProcesses = 3
	}
	v.Services = observation.Section[[]inventory.Service]{State: observation.Ready, LatestStatus: inventory.Ready, AttemptStarted: at, AttemptCompleted: at.Add(time.Second), FactsStarted: at, FactsCompleted: at.Add(time.Second), Facts: &rows}
	if stale {
		v.ID.Sequence = 2
		v.Started, v.Completed, v.AsOf = at.Add(10*time.Second), at.Add(13*time.Second), at.Add(14*time.Second)
		v.Services.State, v.Services.LatestStatus = observation.Stale, inventory.Timeout
		v.Services.AttemptStarted, v.Services.AttemptCompleted = v.Started, v.Completed
	}
	if missing {
		v.Services.State, v.Services.LatestStatus, v.Services.Facts = observation.Missing, inventory.PermissionDenied, nil
	}
	return v
}

func TestServicesReviewedContractExamples(t *testing.T) {
	var vectors struct {
		Fixtures []struct {
			Name, Method, Target string
			Status               int
			Response             map[string]any
		}
	}
	b, err := os.ReadFile("../../docs/contracts/services-v1-examples.json")
	if err != nil || json.Unmarshal(b, &vectors) != nil || len(vectors.Fixtures) != 4 {
		t.Fatal("reviewed vectors unavailable")
	}
	for _, vector := range vectors.Fixtures {
		h, f := testHandler()
		switch vector.Name {
		case "successful_absence":
			f.view = serviceView(false, false, false)
		case "mixed_process_states":
			f.view = serviceView(true, false, false)
		case "stale_after_timeout":
			f.view = serviceView(true, true, false)
		case "missing_after_denial":
			f.view = serviceView(false, false, true)
		default:
			t.Fatal("unknown vector")
		}
		w := request(h, vector.Method, vector.Target, nil)
		if w.Code != vector.Status || !reflect.DeepEqual(object(t, w), vector.Response) || f.reads != 1 {
			t.Fatal("services differs from reviewed vector", vector.Name)
		}
	}
}

func TestServicesRejectSelectorsAndRequestFormsBeforeCache(t *testing.T) {
	base := "/api/v1/observations/current/services"
	for _, suffix := range []string{"?", "?&", "?generation=0123456789abcdef0123456789abcdef.1&", "?name=sshd", "?pid=1", "?probe=1", "?limit=12", "?cursor=x", "?generation=", "?generation=bad", "?generation=0123456789abcdef0123456789abcdef.1&generation=0123456789abcdef0123456789abcdef.1", "?unknown=x", "?bad=%zz", "/", "?generation=0123456789abcdef0123456789abcdef.01"} {
		h, f := testHandler()
		w := request(h, "GET", base+suffix, nil)
		if (w.Code != 400 && w.Code != 404) || f.reads != 0 {
			t.Fatal("services accepted caller selector")
		}
	}
	for _, edit := range []func(*http.Request){
		func(r *http.Request) { r.Header.Del("Authorization") },
		func(r *http.Request) { r.Header.Add("Authorization", "Bearer "+testToken) },
		func(r *http.Request) { r.Host = "evil.example" },
		func(r *http.Request) { r.Header.Set("Origin", "") },
		func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-origin") },
		func(r *http.Request) { r.ContentLength = 1 },
		func(r *http.Request) { r.TransferEncoding = []string{"chunked"} },
		func(r *http.Request) { r.Method = "POST" },
		func(r *http.Request) { r.URL.RawPath = "/api/v1/observations/current/%73ervices" },
	} {
		h, f := testHandler()
		w := request(h, "GET", base, edit)
		if w.Code < 400 || f.reads != 0 || f.refreshes != 0 {
			t.Fatal("service boundary read before denial")
		}
	}
}

func TestServicesPinnedPendingExpiredAndCompatibility(t *testing.T) {
	h, f := testHandler()
	f.view = serviceView(true, false, false)
	summary := object(t, request(h, "GET", "/api/v1/observations/current", nil))
	status := object(t, request(h, "GET", "/api/v1/status", nil))
	base := "/api/v1/observations/current/services"
	w := request(h, "GET", base+"?generation="+generation(f.view.ID), nil)
	if w.Code != 200 || object(t, w)["observation"].(map[string]any)["generation"] != generation(f.view.ID) {
		t.Fatal("service pin lost")
	}
	f.view.Services = observation.Section[[]inventory.Service]{State: observation.Missing, LatestStatus: inventory.Unsupported}
	if !reflect.DeepEqual(summary, object(t, request(h, "GET", "/api/v1/observations/current", nil))) || !reflect.DeepEqual(status, object(t, request(h, "GET", "/api/v1/status", nil))) {
		t.Fatal("existing response shape changed")
	}
	value := object(t, request(h, "GET", base, nil))
	if value["items"] != nil || value["scope"] != "host-process-names" || value["section"].(map[string]any)["count"] != nil {
		t.Fatal("unsupported became absence")
	}
	f.err = observation.ErrPending
	if w := request(h, "GET", base, nil); w.Code != 503 || object(t, w)["error"].(map[string]any)["code"] != "observation_pending" {
		t.Fatal("pending")
	}
	f.err = nil
	f.view.ID.Sequence++
	if w := request(h, "GET", base+"?generation=0123456789abcdef0123456789abcdef.1", nil); w.Code != 410 || object(t, w)["error"].(map[string]any)["code"] != "generation_expired" {
		t.Fatal("expired pin switched to current")
	}
}
