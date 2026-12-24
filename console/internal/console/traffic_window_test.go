// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"context"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/arxwall-console/internal/backend"
)

func windowHistory(t testing.TB) *backend.History {
	t.Helper()
	var d backend.Document
	if json.Unmarshal(trafficVectors(t)["zero-delta"], &d) != nil {
		t.Fatal("fixture")
	}
	h := d.History
	h.Samples[1].Totals = &backend.Totals{Received: "10", Sent: "20"}
	h.Samples[1].Delta = &backend.Delta{Totals: backend.Totals{Received: "10", Sent: "20"}, Elapsed: "10000000000"}
	third := h.Samples[1]
	third.Generation = strings.Split(third.Generation, ".")[0] + ".3"
	third.CounterCompleted = h.Samples[0].CounterCompleted.Add(30 * time.Second)
	third.CounterStarted = third.CounterCompleted
	third.InterfaceCompleted = third.CounterCompleted
	third.InterfaceStarted = third.CounterCompleted
	third.Totals = &backend.Totals{Received: "70", Sent: "80"}
	third.Delta = &backend.Delta{Totals: backend.Totals{Received: "60", Sent: "60"}, Elapsed: "20000000000"}
	h.Samples = append(h.Samples, third)
	return h
}
func TestTrafficWeightedSummaryAndClippedBoundaries(t *testing.T) {
	h := windowHistory(t)
	c, err := selectedTrafficChart(h, trafficSelection{}, nil)
	if err != nil || c.Summary.Count != 2 || c.Summary.Received != "70" || c.Summary.Sent != "80" || c.Summary.Elapsed != "30000000000" || c.Summary.ReceivedRate != "2.33" || c.Summary.SentRate != "2.67" || c.Summary.ReceivedPeak != "3.00" || c.Covered != "30000000000" || c.Uncovered != "0" {
		t.Fatalf("weighted summary: %+v, %v", c, err)
	}
	base := h.Samples[0].CounterCompleted
	c, err = selectedTrafficChart(h, trafficSelection{HasWindow: true, Start: base.Add(5 * time.Second), End: base.Add(25 * time.Second)}, nil)
	if err != nil || c.Summary.Count != 0 || c.Summary.ReceivedRate != "Unavailable" || c.BoundaryExclusions != 2 || c.Uncovered != "20000000000" || len(c.Intervals) != 2 || c.Intervals[0].X1 != "65.00" || c.Intervals[1].X2 != "705.00" {
		t.Fatal("boundary bytes prorated or geometry lost")
	}
	c, err = selectedTrafficChart(h, trafficSelection{HasWindow: true, Start: base.Add(5 * time.Second), End: base.Add(30 * time.Second)}, nil)
	if err != nil || c.Summary.Count != 1 || c.Summary.Received != "60" || c.Summary.ReceivedRate != "3.00" || c.BoundaryExclusions != 1 || c.Covered != "20000000000" || c.Uncovered != "5000000000" || len(c.Rows) != 3 {
		t.Fatal("whole interval coverage or source rows")
	}
}
func TestTrafficIdentitySegmentsOverflowAndCoverageUnion(t *testing.T) {
	h := windowHistory(t)
	h.Samples = h.Samples[:2]
	h.Samples[1].Totals = &backend.Totals{Received: "18446744073709551615", Sent: "18446744073709551615"}
	h.Samples[1].Delta = &backend.Delta{Totals: *h.Samples[1].Totals, Elapsed: "10000000000"}
	baseline := h.Samples[0]
	baseline.Generation = strings.Split(baseline.Generation, ".")[0] + ".3"
	changed := *baseline.Identity
	index := uint32(9)
	changed.Index = &index
	baseline.Identity = &changed
	baseline.CounterCompleted = baseline.CounterCompleted.Add(5 * time.Second)
	baseline.CounterStarted = baseline.CounterCompleted
	baseline.Continuity = "identity-changed"
	next := h.Samples[1]
	next.Generation = strings.Split(next.Generation, ".")[0] + ".4"
	next.Identity = &changed
	next.CounterCompleted = baseline.CounterCompleted.Add(10 * time.Second)
	next.CounterStarted = next.CounterCompleted
	h.Samples = append(h.Samples, baseline, next)
	c := buildTrafficChart(h)
	if c.Summary.Received != "36893488147419103230" || c.Summary.Sent != "36893488147419103230" || c.Summary.Elapsed != "20000000000" || len(c.Segments) != 2 || c.Summary.ReceivedRate != "Unavailable" || c.Covered != "15000000000" || c.Uncovered != "0" {
		t.Fatalf("identity/overflow/union: %+v", c)
	}
	for _, segment := range c.Segments {
		if segment.Covered != "10000000000" || segment.Summary.ReceivedRate != "1844674407370955161.50" {
			t.Fatal("segment precision")
		}
	}
	if c.Rows[2].Sample.Generation != baseline.Generation || len(c.Intervals) != 2 {
		t.Fatal("clock order manufactured")
	}
}
func TestTrafficWindowQueriesRefuseBeforeRead(t *testing.T) {
	h, token, calls := fixture(t)
	session, _ := signIn(t, h, token)
	before := calls.Load()
	for _, raw := range []string{
		"interface=em0&start=2026-10-08T00:00:00Z", "interface=em0&end=2026-10-08T00:00:10Z",
		"interface=em0&start=&end=", "interface=em0&start=2026-10-08T00:00:00%2B00:00&end=2026-10-08T00:00:10Z",
		"interface=em0&start=2026-10-08T00:00:00.0Z&end=2026-10-08T00:00:10Z",
		"interface=em0&start=2026-10-08T00:00:10Z&end=2026-10-08T00:00:00Z",
		"interface=em0&start=2026-10-08T00:00:00Z&end=2026-10-08T01:00:00.000000001Z",
		"interface=em0&interval=bad", "interface=em0&interval=", "interface=em0&start=x&start=y&end=z",
		"interface=em0&unknown=x", "interface=" + strings.Repeat("é", 100), "interface=em0&interval=" + strings.Repeat("x", 512),
	} {
		if serve(h, request(h, "GET", "/traffic?"+raw, "", session)).Code != 400 {
			t.Fatalf("accepted query %s", raw)
		}
	}
	if calls.Load() != before {
		t.Fatal("presentation query reached backend")
	}
}
func TestTrafficWindowPinnedLinksOneReadAndUnavailableSelection(t *testing.T) {
	h, token, _ := fixture(t)
	session, _ := signIn(t, h, token)
	var d backend.Document
	json.Unmarshal(trafficVectors(t)["zero-delta"], &d)
	d.History = windowHistory(t)
	d.Observation.Generation = d.History.Samples[2].Generation
	d.Observation.Completed = d.History.Samples[2].CounterCompleted
	reads := 0
	h.backend = readerFunc(func(_ context.Context, resource string, q url.Values) (backend.Document, error) {
		reads++
		if resource != "history" || len(q) > 2 || q.Has("start") || q.Has("interval") {
			t.Fatal("presentation selector sent to Core")
		}
		return d, nil
	})
	q := url.Values{"interface": {"em0"}, "start": {"2026-10-08T00:00:05Z"}, "end": {"2026-10-08T00:00:30Z"}, "interval": {d.History.Samples[2].Generation}}
	path := "/traffic?" + q.Encode()
	r := serve(h, request(h, "GET", path, "", session))
	body := r.Body.String()
	if r.Code != 200 || reads != 1 || !strings.Contains(body, "Selected source interval") || !strings.Contains(body, "Partial boundary interval; excluded from summary") {
		t.Fatalf("selection %d", r.Code)
	}
	pinned := url.Values{}
	for k, v := range q {
		pinned[k] = v
	}
	pinned.Set("generation", d.Observation.Generation)
	if !strings.Contains(body, `href="/traffic?`+strings.ReplaceAll(pinned.Encode(), "&", "&amp;")+`"`) {
		t.Fatal("current reload is not pinned")
	}
	body = serve(h, request(h, "GET", "/traffic?"+pinned.Encode(), "", session)).Body.String()
	fragmentPage := serve(h, fragment(request(h, "GET", "/traffic?"+pinned.Encode(), "", session)))
	if fragmentPage.Code != 200 || fragmentPage.Header().Get("X-Arxwall-Fragment") != "workspace" || body[strings.Index(body, `<main id="workspace"`):strings.Index(body, `</main>`)+len(`</main>`)] != fragmentPage.Body.String() || reads != 3 {
		t.Fatal("fragment/source selection parity")
	}
	for _, tc := range []struct {
		key, value string
		status     int
	}{
		{"start", "2026-10-07T23:59:59Z", 400}, {"end", "2026-10-08T00:00:31Z", 400},
		{"interval", strings.Repeat("f", 32) + ".1", 404}, {"interval", d.History.Samples[0].Generation, 404},
	} {
		changed := url.Values{}
		for k, v := range pinned {
			changed[k] = v
		}
		changed.Set(tc.key, tc.value)
		before := reads
		w := serve(h, fragment(request(h, "GET", "/traffic?"+changed.Encode(), "", session)))
		if w.Code != tc.status || reads != before+1 || strings.Contains(w.Body.String(), "<svg") || strings.Contains(w.Body.String(), "Traffic history data") || w.Header().Get("X-Arxwall-Fragment") != "workspace" {
			t.Fatal("unavailable selection retained or fell back")
		}
	}
	h.backend = readerFunc(func(_ context.Context, _ string, _ url.Values) (backend.Document, error) {
		reads++
		return backend.Document{}, backend.Failure{Code: "generation_expired"}
	})
	w := serve(h, fragment(request(h, "GET", "/traffic?"+pinned.Encode(), "", session)))
	if w.Code != 410 || strings.Contains(w.Body.String(), "Selected window") {
		t.Fatal("expired window retained")
	}
}
func TestTrafficBaselineZeroAndMaximumWindow(t *testing.T) {
	var d backend.Document
	json.Unmarshal(trafficVectors(t)["zero-delta"], &d)
	c := buildTrafficChart(d.History)
	if c.Summary.ReceivedRate != "0.00" || c.Summary.ReceivedPeak != "0.00" || c.Covered != "10000000000" {
		t.Fatal("true zero omitted")
	}
	d.History.Samples = d.History.Samples[:1]
	c = buildTrafficChart(d.History)
	if c.Duration != "0" || c.Uncovered != "0" || c.Summary.ReceivedRate != "Unavailable" || len(c.Intervals) != 0 {
		t.Fatal("baseline estimate invented")
	}
	base := d.History.Samples[0]
	for i := 1; i < 360; i++ {
		s := base
		s.Generation = strings.Split(base.Generation, ".")[0] + "." + strconv.Itoa(i+1)
		s.CounterCompleted = base.CounterCompleted.Add(time.Duration(i) * 10 * time.Second)
		s.CounterStarted = s.CounterCompleted
		s.Continuity = "continuous"
		s.Delta = &backend.Delta{Totals: backend.Totals{Received: "0", Sent: "0"}, Elapsed: "10000000000"}
		d.History.Samples = append(d.History.Samples, s)
	}
	c = buildTrafficChart(d.History)
	if len(c.Rows) != 360 || len(c.Intervals) != 359 || c.Summary.Count != 359 || c.Covered != "3590000000000" || c.Summary.ReceivedRate != "0.00" {
		t.Fatal("maximum bounded summary")
	}
	var plot plotData
	raw := c.plotJSON(d.History.Samples[359].Generation)
	if len(raw) > 256<<10 || json.Unmarshal([]byte(raw), &plot) != nil || len(plot.Intervals) != 359 {
		t.Fatal("maximum bounded plot lost a valid interval")
	}
	c.Intervals[0].Plot.X2 = c.Intervals[0].Plot.X1
	if c.plotJSON(d.History.Samples[359].Generation) != "" {
		t.Fatal("plotted collapsed coordinates")
	}
}
func FuzzTrafficWindowSelectors(f *testing.F) {
	for _, q := range []string{"interface=em0", "interface=em0&start=2026-10-08T00:00:00Z&end=2026-10-08T00:00:10Z", "interface=%FF", "interface=em0&interval=bad"} {
		f.Add(q)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		q, s, e := trafficQuery(raw)
		if e == nil {
			if len(q.Encode()) > 512 || q.Has("start") || q.Has("interval") || s.HasWindow && (!s.Start.Before(s.End) || s.End.Sub(s.Start) > time.Hour) {
				t.Fatal("selector boundary")
			}
		}
	})
}
