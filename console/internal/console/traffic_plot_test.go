// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"context"
	"embed"
	"encoding/json"
	"html"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/arxwall-console/internal/backend"
)

//go:embed assets/traffic.js assets/uPlot.iife.min.js assets/uPlot.min.css
var plotAssets embed.FS

func TestTrafficPlotSelectedHistoryOnly(t *testing.T) {
	h, token, _ := fixture(t)
	s, _ := signIn(t, h, token)
	var d backend.Document
	json.Unmarshal(trafficVectors(t)["zero-delta"], &d)
	reads := 0
	h.backend = readerFunc(func(_ context.Context, r string, q url.Values) (backend.Document, error) {
		reads++
		if r != "history" {
			return backend.Document{}, backend.Failure{Code: "observation_pending"}
		}
		if q.Get("interface") == "missing" {
			return backend.Document{}, backend.Failure{Code: "interface_not_observed"}
		}
		return d, nil
	})
	path := "/traffic?interface=em0"
	get := func(path string) string { return serve(h, request(h, "GET", path, "", s)).Body.String() }
	if strings.Contains(get(path), "traffic-chart-data") || strings.Contains(get(path), "uPlot.") {
		t.Fatal("enabled before qualification")
	}
	h.trafficPreview = &plotAssets
	for _, p := range []string{"/", "/traffic", "/login"} {
		if strings.Contains(get(p), "uPlot.") {
			t.Fatal("chart assets outside history")
		}
	}
	missing := get("/traffic?interface=missing")
	if !strings.Contains(missing, "uPlot.iife.min.js") || strings.Contains(missing, "traffic-chart-data") {
		t.Fatal("unavailable history must support subsequent reload without stale facts")
	}
	d.History.Interface = "</template><script>bad()</script>&\"\u2028雪"
	before := reads
	body := get(path)
	for _, want := range []string{`href="#traffic-sources"`, `id="traffic-sources"`, `href="#traffic-end-of-table"`, `id="traffic-end-of-table"`} {
		if !strings.Contains(body, want) {
			t.Errorf("missing source navigation %s", want)
		}
	}
	for _, sample := range d.History.Samples {
		label := `aria-label="Inspect source interval`
		if !strings.Contains(body, label+" ending "+chartTime(sample.CounterCompleted)) {
			t.Error("source link has no contextual accessible name")
		}
	}
	if reads != before+1 || strings.Contains(body, "<script>bad()") || !strings.Contains(body, "<svg") || !strings.Contains(body, "Exact source values") {
		t.Fatal("unsafe or missing ordinary evidence")
	}
	// The reload handler clears these static descendants in bulk. A new
	// HTMX control here would need its own cleanup before removal.
	for start, end := range map[string]string{`<svg class="traffic-chart"`: "</svg>", "<tbody>": "</tbody>"} {
		_, rest, found := strings.Cut(body, start)
		group, _, closed := strings.Cut(rest, end)
		if !found || !closed || strings.Contains(group, "hx-") || strings.Contains(group, "<form") {
			t.Errorf("expected static traffic markup in %s", start)
		}
	}
	const marker = `<template id="traffic-chart-data">`
	_, part, ok := strings.Cut(body, marker)
	raw, _, end := strings.Cut(part, "</template>")
	var data struct {
		Interface, Generation string
		Intervals             []struct {
			Rate     string  `json:"receive_rate"`
			Received string  `json:"received_delta"`
			Y        float64 `json:"receive_y"`
		}
	}
	if !ok || !end || strings.Contains(raw, "<") || json.Unmarshal([]byte(html.UnescapeString(raw)), &data) != nil || data.Interface != d.History.Interface || data.Generation != d.Observation.Generation || len(data.Intervals) != 1 || data.Intervals[0].Rate != "0.00" || data.Intervals[0].Received != "0" || data.Intervals[0].Y != 0 {
		t.Fatal("inert chart data or genuine zero lost")
	}
	req := request(h, "GET", path, "", s)
	req.Header.Set("HX-Request", "true")
	req.Header.Set("HX-Target", "workspace")
	fragment := serve(h, req).Body.String()
	if strings.Contains(fragment, "<script") || !strings.Contains(fragment, marker) {
		t.Fatal("fragment asset/data boundary")
	}
	for _, asset := range []string{"traffic.js", "uPlot.iife.min.js", "uPlot.min.css"} {
		p := "/assets/" + asset
		w := serve(h, request(h, "GET", p, ""))
		if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(body, `/assets/`+asset+`" integrity="sha384-`) || serve(h, request(h, "GET", p+"?q", "")).Code != 400 || serve(h, request(h, "POST", p, "")).Code != 400 {
			t.Fatalf("asset policy %s", asset)
		}
	}
}
func TestPlotClippedSourcesAndUnavailableRates(t *testing.T) {
	h := windowHistory(t)
	start := h.Samples[0].CounterCompleted
	c, err := selectedTrafficChart(h, trafficSelection{HasWindow: true, Start: start.Add(5 * time.Second), End: start.Add(25 * time.Second)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var p plotData
	if json.Unmarshal([]byte(c.plotJSON(h.Samples[2].Generation)), &p) != nil || len(p.Intervals) != 2 || p.Summary.ReceiveRate != nil || p.Summary.SendRate != nil {
		t.Fatal("invented summary")
	}
	a, b := p.Intervals[0], p.Intervals[1]
	if a.X1 != 0 || a.X2 != 5 || b.X1 != 5 || b.X2 != 20 || a.Included || b.Included || a.LeftCompleted != start.Format(time.RFC3339Nano) || a.RightGeneration != b.LeftGeneration || b.ReceivedDelta != "60" || b.ReceiveRate != "3.00" {
		t.Fatal("boundary or exact source changed")
	}
	h.Samples[1].Continuity = "unknown"
	if buildTrafficChart(h).plotJSON(h.Samples[2].Generation) != "" {
		t.Fatal("fabricated interval across gap")
	}
	c.Interface = strings.Repeat("&", 256<<10)
	if c.plotJSON("example") != "" {
		t.Fatal("oversize JSON accepted")
	}
}
