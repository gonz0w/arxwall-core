// SPDX-License-Identifier: BSD-3-Clause
package management

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gonz0w/arxwall-core/internal/inventory"
	"github.com/gonz0w/arxwall-core/internal/observation"
)

func historyFixture() observation.TrafficHistory {
	v := fixtureView()
	v.ID.Sequence = 2
	v.Completed = v.Started.Add(10 * time.Second)
	first := observation.TrafficSample{Generation: observation.ID{Context: v.ID.Context, Sequence: 1}, CounterStatus: inventory.Ready, InterfaceStatus: inventory.Ready,
		CounterStarted: v.Started, CounterCompleted: v.Started, InterfaceStarted: v.Started, InterfaceCompleted: v.Started,
		Continuity: observation.TrafficBaseline, Totals: &observation.TrafficTotals{Received: 0, Sent: 0}, Identity: &observation.TrafficIdentity{Index: 1, MTU: 1500, Flags: 1}}
	second := first
	second.Generation = v.ID
	second.CounterStarted = v.Completed
	second.CounterCompleted = v.Completed
	second.InterfaceStarted = v.Completed.Add(-time.Second)
	second.InterfaceCompleted = second.InterfaceStarted
	second.Continuity = observation.TrafficContinuous
	second.Totals = &observation.TrafficTotals{Received: ^uint64(0), Sent: 0}
	second.Delta = &observation.TrafficDelta{Received: ^uint64(0), Sent: 0, ElapsedNS: uint64(10 * time.Second)}
	mtu := uint32(1500)
	v.Interfaces = sectionFixture([]inventory.Interface{{Name: "em0", Index: 1, MTU: &mtu, Flags: 1}})
	v.Interfaces.AttemptStarted, v.Interfaces.AttemptCompleted = second.InterfaceStarted, second.InterfaceCompleted
	v.Interfaces.FactsStarted, v.Interfaces.FactsCompleted = second.InterfaceStarted, second.InterfaceCompleted
	v.Counters = sectionFixture([]inventory.Counter{{Name: "em0", MTU: 1500, ReceivedBytes: ^uint64(0), SentBytes: 0}})
	v.Counters.AttemptStarted, v.Counters.AttemptCompleted = second.CounterStarted, second.CounterCompleted
	v.Counters.FactsStarted, v.Counters.FactsCompleted = second.CounterStarted, second.CounterCompleted
	v.AsOf = v.Completed
	return observation.TrafficHistory{Observation: v, Interface: "em0", Samples: []observation.TrafficSample{first, second}}
}
func historyHandler() (*handler, *fixtureProvider) {
	h, f := testHandler()
	f.history = historyFixture()
	f.view = f.history.Observation
	return h, f
}

func TestHistoryExactWireAndGapSemantics(t *testing.T) {
	h, f := historyHandler()
	r := object(t, request(h, "GET", "/api/v1/observations/current/history?interface=em0&generation="+generation(f.view.ID), nil))
	if r["observation"].(map[string]any)["generation"] != generation(f.view.ID) || f.reads != 0 || f.historyReads != 1 {
		t.Fatal("mixed or extra cache read")
	}
	series := r["history"].(map[string]any)
	samples := series["samples"].([]any)
	if series["interface"] != "em0" || series["max_samples"] != float64(360) || series["window_seconds"] != float64(3600) {
		t.Fatal("history bounds lost")
	}
	first := samples[0].(map[string]any)
	last := samples[1].(map[string]any)
	if first["delta"] != nil || first["totals"].(map[string]any)["received_bytes"] != "0" {
		t.Fatal("baseline or zero altered")
	}
	delta := last["delta"].(map[string]any)
	if delta["received_bytes"] != "18446744073709551615" || delta["sent_bytes"] != "0" || delta["elapsed_ns"] != "10000000000" || last["totals"].(map[string]any)["received_bytes"] != "18446744073709551615" {
		t.Fatal("integer precision altered")
	}
	if last["counter_started"] == last["interface_started"] || last["counter_status"] != "ready" || last["continuity"] != "continuous" {
		t.Fatal("counter identity intervals lost")
	}
	for _, reason := range []observation.TrafficContinuity{observation.TrafficCounterUnavailable, observation.TrafficCounterReset, observation.TrafficIdentityChanged, observation.TrafficTimingGap, observation.TrafficIdentityUnavailable, observation.TrafficInterfaceMissing} {
		p := &f.history.Samples[1]
		p.Continuity = reason
		p.Delta = nil
		if reason == observation.TrafficCounterUnavailable {
			p.CounterStatus = inventory.Timeout
			p.Totals = nil
			f.history.Observation.Counters.State = observation.Stale
			f.history.Observation.Counters.LatestStatus = inventory.Timeout
		}
		if reason == observation.TrafficIdentityUnavailable {
			p.InterfaceStatus = inventory.PermissionDenied
			p.Identity = nil
		}
		w := request(h, "GET", "/api/v1/observations/current/history?interface=em0", nil)
		r := object(t, w)
		last := r["history"].(map[string]any)["samples"].([]any)[1].(map[string]any)
		if w.Code != 200 || last["continuity"] != string(reason) || last["delta"] != nil {
			t.Fatal("gap replaced with rate")
		}
		if reason == observation.TrafficCounterUnavailable && (last["totals"] != nil || r["counters"].(map[string]any)["state"] != "stale") {
			t.Fatal("stale totals became a fresh point")
		}
		f.history = historyFixture()
	}
	status := object(t, request(h, "GET", "/api/v1/status", nil))
	if status["implemented"].(map[string]any)["counter_history"] != true {
		t.Fatal("capability missing")
	}
}

func TestHistorySelectorsAuthAndFixedErrors(t *testing.T) {
	for _, raw := range []string{"", "interface=", "interface=em0&interface=em1", "interface=em0&limit=1", "interface=em0&cursor=x", "interface=em0&generation=", "interface=em0&generation=x", "interface=em0&generation=x&generation=x", "interface=bad%00name", "interface=%FF", "interface=" + strings.Repeat("x", 257), "interface=em0&x=" + strings.Repeat("x", 512)} {
		h, f := historyHandler()
		w := request(h, "GET", "/api/v1/observations/current/history?"+raw, nil)
		if w.Code != 400 || f.historyReads != 0 || f.reads != 0 || strings.Contains(w.Body.String(), "bad") {
			t.Fatal("bad query reached cache or reflected input", w.Code)
		}
	}
	for _, tc := range []struct {
		edit   func(*http.Request)
		status int
	}{
		{func(r *http.Request) { r.Header.Del("Authorization") }, 401},
		{func(r *http.Request) { r.Header.Set("Origin", "http://evil.example") }, 403},
		{func(r *http.Request) { r.Host = "evil.example" }, 403},
		{func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-origin") }, 403},
	} {
		h, f := historyHandler()
		w := request(h, "GET", "/api/v1/observations/current/history?interface=em0", tc.edit)
		if w.Code != tc.status || f.historyReads != 0 || f.reads != 0 {
			t.Fatal("history authority bypass")
		}
	}
	for _, tc := range []struct {
		err    error
		code   string
		status int
	}{
		{observation.ErrPending, "observation_pending", 503}, {observation.ErrExpired, "generation_expired", 410},
		{observation.ErrInterfaceNotObserved, "interface_not_observed", 404}, {errors.New("sensitive-fixture"), "observation_unavailable", 503},
	} {
		h, f := historyHandler()
		f.err = tc.err
		w := request(h, "GET", "/api/v1/observations/current/history?interface=em0", nil)
		if w.Code != tc.status || object(t, w)["error"].(map[string]any)["code"] != tc.code || strings.Contains(w.Body.String(), "sensitive-fixture") {
			t.Fatal("error changed or reflected")
		}
	}
	h, f := historyHandler()
	if request(h, "GET", "/api/v1/observations/current/history?interface=em0&generation="+generation(observation.ID{Context: f.view.ID.Context, Sequence: 99}), nil).Code != 410 {
		t.Fatal("selector fell back")
	}
	if request(h, "GET", "/api/v1/observations/current/history?interface=%3Cscript%3E", nil).Code != 404 {
		t.Fatal("unknown interface invented")
	}
	if request(h, "POST", "/api/v1/observations/current/history?interface=em0", nil).Code != 405 {
		t.Fatal("mutation method allowed")
	}
}

func TestHistoryClientUsesFixedPathAndPreservesJSON(t *testing.T) {
	directory := clientDirectory(t)
	credential, _ := LoadCredential(directory)
	h, f := historyHandler()
	h.credential = credential
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { r.Host = h.authority; h.ServeHTTP(w, r) }))
	defer server.Close()
	client, err := NewClient(directory, strings.TrimPrefix(server.URL, "http://"), "")
	if err != nil {
		t.Fatal(err)
	}
	r, err := client.Request(context.Background(), "history", url.Values{"interface": {"em0"}, "generation": {generation(f.view.ID)}})
	if err != nil || !strings.Contains(string(r.Body), `"received_bytes":"18446744073709551615"`) || !strings.Contains(string(r.Body), `"delta":null`) {
		t.Fatal("client altered response")
	}
	for _, q := range []url.Values{nil, {"interface": {""}}, {"interface": {"em0"}, "limit": {"1"}}, {"interface": {"em0", "em1"}}, {"interface": {"bad\x00name"}}} {
		if _, err := client.Request(context.Background(), "history", q); !errors.Is(err, ErrClient) {
			t.Fatal("client sent malformed selection")
		}
	}
	if f.historyReads != 1 {
		t.Fatal("invalid selections made requests")
	}
	r, err = client.Request(context.Background(), "history", url.Values{"interface": {"never-observed"}})
	if !errors.Is(err, ErrAPI) || r.Status != 404 || !strings.Contains(string(r.Body), "interface_not_observed") {
		t.Fatal("client hid absence error")
	}
}

func TestHistoryWireMaximumResponseBound(t *testing.T) {
	h, f := historyHandler()
	p := f.history.Samples[1]
	f.history.Samples = make([]observation.TrafficSample, 360)
	for n := range f.history.Samples {
		f.history.Samples[n] = p
	}
	w := request(h, "GET", "/api/v1/observations/current/history?interface=em0", nil)
	if w.Code != 200 || w.Body.Len() > 2<<20 || len(object(t, w)["history"].(map[string]any)["samples"].([]any)) != 360 {
		t.Fatal("bounded history response unavailable")
	}
}

func FuzzHistorySelectors(f *testing.F) {
	for _, raw := range []string{"interface=em0", "interface=em0&generation=01000000000000000000000000000000.2", "interface=%00", "interface=%FF", "interface=x&interface=x", "interface=x&cursor=x"} {
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		s, err := selectHistory(raw)
		if err != nil {
			return
		}
		if len(raw) > 512 || len(s.name) == 0 || len(s.name) > 256 || !utf8.ValidString(s.name) {
			t.Fatal("selector bound escaped")
		}
		for _, r := range s.name {
			if unicode.IsControl(r) {
				t.Fatal("control escaped")
			}
		}
		q := url.Values{"interface": {s.name}}
		if s.id != (observation.ID{}) {
			q.Set("generation", generation(s.id))
		}
		if canonical := q.Encode(); len(canonical) <= 512 {
			other, err := selectHistory(canonical)
			if err != nil || other != s {
				t.Fatal("selection not stable")
			}
		}
	})
}

func TestHistoryContractExamples(t *testing.T) {
	type vector struct {
		Name     string         `json:"name"`
		Response map[string]any `json:"response"`
	}
	type examples struct {
		Version    int      `json:"version"`
		Provenance string   `json:"provenance"`
		Fixtures   []vector `json:"fixtures"`
	}
	actual := examples{Version: 1, Provenance: "Synthetic public history vectors; no native observation or credentials."}
	for _, name := range []string{"exact-totals-and-delta", "zero-delta", "counter-failure", "identity-unavailable", "counter-reset", "identity-changed", "timing-gap"} {
		h, f := historyHandler()
		p := &f.history.Samples[1]
		switch name {
		case "zero-delta":
			p.Totals = &observation.TrafficTotals{}
			p.Delta = &observation.TrafficDelta{ElapsedNS: uint64(10 * time.Second)}
		case "counter-failure":
			p.Continuity = observation.TrafficCounterUnavailable
			p.CounterStatus = inventory.Timeout
			p.Totals = nil
			p.Delta = nil
			f.history.Observation.Counters.State = observation.Stale
			f.history.Observation.Counters.LatestStatus = inventory.Timeout
			f.history.Observation.Counters.FactsStarted = f.history.Samples[0].CounterStarted
			f.history.Observation.Counters.FactsCompleted = f.history.Samples[0].CounterCompleted
		case "identity-unavailable":
			p.Continuity = observation.TrafficIdentityUnavailable
			p.InterfaceStatus = inventory.PermissionDenied
			p.Identity = nil
			p.Delta = nil
			f.history.Observation.Interfaces.State = observation.Stale
			f.history.Observation.Interfaces.LatestStatus = inventory.PermissionDenied
			f.history.Observation.Interfaces.FactsStarted = f.history.Samples[0].InterfaceStarted
			f.history.Observation.Interfaces.FactsCompleted = f.history.Samples[0].InterfaceCompleted
		case "counter-reset":
			p.Continuity = observation.TrafficCounterReset
			f.history.Samples[0].Totals = &observation.TrafficTotals{Received: 10, Sent: 0}
			p.Totals = &observation.TrafficTotals{Received: 9, Sent: 0}
			p.Delta = nil
		case "identity-changed":
			p.Continuity = observation.TrafficIdentityChanged
			identity := *p.Identity
			identity.Index = 2
			p.Identity = &identity
			p.Delta = nil
		case "timing-gap":
			p.Continuity = observation.TrafficTimingGap
			p.CounterStarted = p.CounterStarted.Add(21 * time.Second)
			p.CounterCompleted = p.CounterStarted
			f.history.Observation.Completed = p.CounterCompleted
			f.history.Observation.AsOf = p.CounterCompleted
			f.history.Observation.Counters.AttemptStarted = p.CounterStarted
			f.history.Observation.Counters.AttemptCompleted = p.CounterCompleted
			f.history.Observation.Counters.FactsStarted = p.CounterStarted
			f.history.Observation.Counters.FactsCompleted = p.CounterCompleted
			p.InterfaceStarted = p.CounterStarted.Add(-time.Second)
			p.InterfaceCompleted = p.InterfaceStarted
			f.history.Observation.Started = p.InterfaceStarted
			f.history.Observation.Interfaces.AttemptStarted = p.InterfaceStarted
			f.history.Observation.Interfaces.AttemptCompleted = p.InterfaceCompleted
			f.history.Observation.Interfaces.FactsStarted = p.InterfaceStarted
			f.history.Observation.Interfaces.FactsCompleted = p.InterfaceCompleted
			p.Delta = nil
		}
		totals := p.Totals
		if totals == nil {
			totals = f.history.Samples[0].Totals
		}
		f.history.Observation.Counters.Facts = &[]inventory.Counter{{Name: "em0", MTU: 1500, ReceivedBytes: totals.Received, SentBytes: totals.Sent}}
		identity := p.Identity
		if identity == nil {
			identity = f.history.Samples[0].Identity
		}
		mtu := identity.MTU
		f.history.Observation.Interfaces.Facts = &[]inventory.Interface{{Name: "em0", Index: identity.Index, MTU: &mtu, Flags: identity.Flags, RoutingDomain: identity.RoutingDomain}}
		actual.Fixtures = append(actual.Fixtures, vector{name, object(t, request(h, "GET", "/api/v1/observations/current/history?interface=em0", nil))})
	}
	path := "../../docs/contracts/history-v1-examples.json"
	if *updateExamples {
		data, err := json.MarshalIndent(actual, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var expected examples
	if json.Unmarshal(data, &expected) != nil || !reflect.DeepEqual(actual, expected) {
		t.Fatal("public history examples differ; review explicit regeneration")
	}
}
