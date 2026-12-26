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

func checkView(name string) observation.View {
	v := fixtureView()
	b, _ := hex.DecodeString("0123456789abcdef0123456789abcdef")
	copy(v.ID.Context[:], b)
	at := time.Date(2026, 10, 15, 0, 0, 0, 0, time.UTC)
	end := at.Add(500 * time.Millisecond)
	v.Started, v.Completed, v.AsOf = at, end, at.Add(time.Second)
	s := observation.Section[inventory.ServiceCheck]{State: observation.Ready, LatestStatus: inventory.Ready, AttemptStarted: at, AttemptCompleted: end, FactsStarted: at, FactsCompleted: end, Facts: &inventory.ServiceCheck{Synchronized: true}}
	switch name {
	case "reported_unsynchronized":
		s.Facts.Synchronized = false
	case "timeout_retains_satisfied", "native_error_retains_unsatisfied", "malformed_reply_retains_satisfied":
		v.ID.Sequence = 2
		v.Started, v.Completed, v.AsOf = at.Add(10*time.Second), end.Add(10*time.Second), at.Add(11*time.Second)
		s.State = observation.Stale
		s.AttemptStarted, s.AttemptCompleted = v.Started, v.Completed
		s.LatestStatus = inventory.Timeout
		if name == "native_error_retains_unsatisfied" {
			s.LatestStatus = inventory.NativeError
			s.Facts.Synchronized = false
		}
		if name == "malformed_reply_retains_satisfied" {
			s.LatestStatus = inventory.Malformed
		}
	case "aged_success_at_exact_generation":
		s.State = observation.Stale
		v.AsOf = at.Add(31 * time.Second)
	}
	missing := map[string]inventory.Status{"first_permission_denied": inventory.PermissionDenied, "unconfigured": inventory.NotCollected, "unsupported_profile": inventory.Unsupported, "first_native_error": inventory.NativeError, "reply_limit_first_failure": inventory.LimitExceeded, "canceled_first_failure": inventory.Canceled}
	if status, ok := missing[name]; ok {
		s.State = observation.Missing
		s.LatestStatus = status
		s.Facts = nil
	}
	v.ServiceChecks = s
	return v
}
func TestServiceCheckReviewedVectors(t *testing.T) {
	var examples struct {
		Fixtures []struct {
			Name, Method, Target string
			Status               int
			Response             map[string]any
		}
	}
	b, err := os.ReadFile("../../docs/contracts/service-checks-v1-examples.json")
	if err != nil || json.Unmarshal(b, &examples) != nil || len(examples.Fixtures) != 18 {
		t.Fatal("reviewed examples unavailable")
	}
	for _, test := range examples.Fixtures {
		if test.Name == "old_core_resource" {
			continue
		} // exercised as the actual CLI's older-backend pairing
		t.Run(test.Name, func(t *testing.T) {
			h, f := testHandler()
			f.view = checkView(test.Name)
			if test.Name == "pending" {
				f.err = observation.ErrPending
			}
			w := request(h, test.Method, test.Target, nil)
			if w.Code != test.Status || !reflect.DeepEqual(canonicalCheckTimes(t, object(t, w)), canonicalCheckTimes(t, test.Response)) {
				t.Fatalf("contract differs: %s", w.Body.String())
			}
			if f.refreshes != 0 || test.Status == 400 && f.reads != 0 {
				t.Fatal("invalid selector reached cache or scheduled work")
			}
		})
	}
}
func TestServiceCheckAuthoritySelectionAndCompatibility(t *testing.T) {
	base := "/api/v1/observations/current/service-checks"
	for _, suffix := range []string{"?", "?&", "?check=ntpd.clock-synchronized", "?service=ntpd", "?target=x", "?path=x", "?timeout=1", "?pid=1", "?limit=1", "?cursor=x", "?generation=", "?generation=bad", "?generation=0123456789abcdef0123456789abcdef.1&", "?%67eneration=0123456789abcdef0123456789abcdef.1", "/"} {
		h, f := testHandler()
		w := request(h, "GET", base+suffix, nil)
		if w.Code < 400 || f.reads != 0 || f.refreshes != 0 {
			t.Fatal("arbitrary selector admitted")
		}
	}
	for _, edit := range []func(*http.Request){
		func(r *http.Request) { r.Header.Del("Authorization") }, func(r *http.Request) { r.Header.Add("Authorization", "Bearer "+testToken) }, func(r *http.Request) { r.Host = "evil.example" }, func(r *http.Request) { r.Header.Set("Origin", "") }, func(r *http.Request) { r.ContentLength = 1 }, func(r *http.Request) { r.TransferEncoding = []string{"chunked"} }, func(r *http.Request) { r.Method = "POST" }, func(r *http.Request) { r.URL.RawPath = "/api/v1/observations/current/%73ervice-checks" },
	} {
		h, f := testHandler()
		if w := request(h, "GET", base, edit); w.Code < 400 || f.reads != 0 || f.refreshes != 0 {
			t.Fatal("authority before cache")
		}
	}
	h, f := testHandler()
	f.view = serviceView(true, false, false)
	before := make([]map[string]any, 3)
	paths := []string{"/api/v1/status", "/api/v1/observations/current", "/api/v1/observations/current/services"}
	for i, path := range paths {
		before[i] = object(t, request(h, "GET", path, nil))
	}
	f.view.ServiceChecks = checkView("reported_synchronized").ServiceChecks
	for i, path := range paths {
		if !reflect.DeepEqual(before[i], object(t, request(h, "GET", path, nil))) {
			t.Fatal("legacy wire changed")
		}
	}
}

// RFC3339 permits fractional trailing zeroes; Go JSON uses shortest precision.
// Normalize only defined timestamp fields, preserving all other wire values.
func canonicalCheckTimes(t *testing.T, value map[string]any) map[string]any {
	t.Helper()
	for key, v := range value {
		if child, ok := v.(map[string]any); ok {
			canonicalCheckTimes(t, child)
		}
		switch key {
		case "started", "completed", "as_of", "attempt_started", "attempt_completed", "facts_started", "facts_completed":
			if v != nil {
				parsed, err := time.Parse(time.RFC3339Nano, v.(string))
				if err != nil {
					t.Fatal(err)
				}
				value[key] = parsed.UTC().Format(time.RFC3339Nano)
			}
		}
	}
	return value
}

func TestEndpointContract(t *testing.T) {
	var examples struct {
		Fixtures []struct {
			Name, Method, Target string
			Status               int
			Response             map[string]any
		}
	}
	b, err := os.ReadFile("../../docs/milestones/M1/service-health/service-readiness-v1.json")
	if err != nil || json.Unmarshal(b, &examples) != nil || len(examples.Fixtures) != 7 {
		t.Fatal("missing readiness vectors")
	}
	for _, ex := range examples.Fixtures {
		t.Run(ex.Name, func(t *testing.T) {
			h, f := testHandler()
			name := map[string]string{"mixed": "reported_synchronized", "no_listener": "reported_unsynchronized", "timeout_retains_mixed": "timeout_retains_satisfied"}[ex.Name]
			if name == "" {
				name = ex.Name
			}
			f.view = checkView(name)
			if name == "pending" {
				f.err = observation.ErrPending
			}
			s := f.view.ServiceChecks
			e := observation.Section[inventory.EndpointFacts]{State: s.State, LatestStatus: s.LatestStatus, AttemptStarted: s.AttemptStarted, AttemptCompleted: s.AttemptCompleted, FactsStarted: s.FactsStarted, FactsCompleted: s.FactsCompleted}
			if s.Facts != nil {
				e.Facts = new(inventory.EndpointFacts)
				if s.Facts.Synchronized {
					copy(e.Facts[:], "???????11??")
				} else {
					copy(e.Facts[:], "???????0???")
				}
			}
			f.view.Endpoints = e
			w := request(h, ex.Method, ex.Target, nil)
			if w.Code != ex.Status || !reflect.DeepEqual(canonicalCheckTimes(t, object(t, w)), canonicalCheckTimes(t, ex.Response)) || f.refreshes != 0 {
				t.Fatalf("unexpected result %s", w.Body.String())
			}
		})
	}
	h, f := testHandler()
	const base = "/api/v1/observations/current/service-readiness"
	for _, q := range []string{"?", "?service=sshd", "?limit=1", "?generation=", "?target=x"} {
		if w := request(h, "GET", base+q, nil); w.Code != 400 {
			t.Fatal("selector admitted")
		}
	}
	if w := request(h, "GET", base, func(r *http.Request) { r.Header.Del("Authorization") }); w.Code != 401 || f.reads != 0 {
		t.Fatal("unauthorized cache read")
	}
}
