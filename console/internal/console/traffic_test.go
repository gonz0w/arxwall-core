// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/arxwall-console/internal/backend"
)

func trafficVectors(t testing.TB) map[string]json.RawMessage {
	t.Helper()
	data, err := os.ReadFile("../../testdata/history-v1-examples.json")
	if err != nil {
		t.Fatal(err)
	}
	var packet struct {
		Fixtures []struct {
			Name     string
			Response json.RawMessage
		}
	}
	if json.Unmarshal(data, &packet) != nil {
		t.Fatal("history vectors")
	}
	out := map[string]json.RawMessage{}
	for _, v := range packet.Fixtures {
		out[v.Name] = v.Response
	}
	return out
}
func TestTrafficIntervalsExactValuesAndGaps(t *testing.T) {
	for name, data := range trafficVectors(t) {
		var d backend.Document
		json.Unmarshal(data, &d)
		c := buildTrafficChart(d.History)
		want := 0
		if name == "exact-totals-and-delta" || name == "zero-delta" {
			want = 1
		}
		if len(c.Intervals) != want || len(c.Rows) != 2 {
			t.Fatalf("interval/gap %s", name)
		}
		for _, v := range c.Intervals {
			for _, s := range []string{v.X1, v.X2, v.ReceivedY, v.SentY} {
				n, e := strconv.ParseFloat(s, 64)
				if e != nil || n < 0 || n > 705 {
					t.Fatal("chart coordinate")
				}
			}
		}
		if name == "zero-delta" && (c.Rows[1].ReceivedRate != "0.00" || c.Intervals[0].ReceivedY != "230.00") {
			t.Fatal("genuine zero hidden")
		}
		if name == "exact-totals-and-delta" && c.Rows[1].ReceivedRate != "1844674407370955161.50" {
			t.Fatal("rounded integer before division")
		}
	}
	var d backend.Document
	json.Unmarshal(trafficVectors(t)["zero-delta"], &d)
	s := d.History.Samples[1]
	s.Continuity = "future-continuity"
	d.History.Samples = append(d.History.Samples, s)
	if c := buildTrafficChart(d.History); len(c.Intervals) != 1 || c.Rows[2].Estimated {
		t.Fatal("unknown bridged")
	}
}
func TestHistoryPublicHTTPToAuthenticatedPage(t *testing.T) {
	h, token, _ := fixture(t)
	session, _ := signIn(t, h, token)
	for name, data := range trafficVectors(t) {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			os.Chmod(dir, 0700)
			os.WriteFile(filepath.Join(dir, "management.token"), []byte(token+"\n"), 0600)
			requests := 0
			core := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests++
				if r.URL.Path != "/api/v1/observations/current/history" || r.URL.Query().Get("interface") != "em0" || r.Header.Get("Authorization") != "Bearer "+token {
					t.Error("public history selection")
				}
				w.Header().Set("Content-Type", "application/json")
				w.Write(data)
			}))
			defer core.Close()
			client, err := backend.New(dir, strings.TrimPrefix(core.URL, "http://"), "")
			if err != nil {
				t.Fatal(err)
			}
			h.backend = client
			var d backend.Document
			json.Unmarshal(data, &d)
			path := "/traffic?" + url.Values{"interface": {"em0"}, "generation": {d.Observation.Generation}}.Encode()
			w := serve(h, request(h, "GET", path, "", session))
			body := w.Body.String()
			if w.Code != 200 || requests != 1 || strings.Contains(body, token) || !strings.Contains(body, "Exact source values") || !strings.Contains(body, d.Observation.Generation) || !strings.Contains(body, "aria-label=\"Traffic history data\"") {
				t.Fatalf("history page %d", w.Code)
			}
			if name == "exact-totals-and-delta" && (!strings.Contains(body, "18446744073709551615") || !strings.Contains(body, "1844674407370955161.50")) {
				t.Fatal("exact table precision")
			}
			plotted := strings.Contains(body, "<svg")
			if plotted != (name == "zero-delta" || name == "exact-totals-and-delta") {
				t.Fatal("gap plotted")
			}
		})
	}
}
func TestTrafficSelectionRefusalsAndEscaping(t *testing.T) {
	h, token, calls := fixture(t)
	session, _ := signIn(t, h, token)
	before := calls.Load()
	for _, raw := range []string{"interface=em0&limit=1", "interface=", "interface=%FF", "interface=em0&interface=em1", "interface=em0&generation=bad"} {
		if serve(h, request(h, "GET", "/traffic?"+raw, "", session)).Code != 400 {
			t.Fatal("history query accepted")
		}
	}
	if calls.Load() != before {
		t.Fatal("invalid selector reached backend")
	}
	for _, code := range []string{"generation_expired", "interface_not_observed", "observation_pending"} {
		invoked := 0
		h.backend = readerFunc(func(_ context.Context, r string, q url.Values) (backend.Document, error) {
			invoked++
			return backend.Document{}, backend.Failure{Code: code}
		})
		w := serve(h, request(h, "GET", "/traffic?interface=em0", "", session))
		want := map[string]int{"generation_expired": 410, "interface_not_observed": 404, "observation_pending": 503}[code]
		if w.Code != want || invoked != 1 || !strings.Contains(w.Body.String(), "interface=em0") || strings.Contains(w.Body.String(), "<svg") {
			t.Fatal("history error fallback")
		}
	}
	var d backend.Document
	json.Unmarshal(trafficVectors(t)["zero-delta"], &d)
	d.History.Interface = `<img src=x onerror=alert(1)>`
	d.History.Samples[1].Continuity = "<script>bad</script>"
	h.backend = readerFunc(func(_ context.Context, _ string, _ url.Values) (backend.Document, error) { return d, nil })
	w := serve(h, request(h, "GET", "/traffic?interface=em0", "", session))
	if w.Code != 200 || strings.Contains(w.Body.String(), "<img") || strings.Contains(w.Body.String(), "<script>") || strings.Contains(w.Body.String(), "<svg") {
		t.Fatal("untrusted chart text")
	}
}

// The first interval is a genuine zero. The walkthrough includes a gap,
// while the resource checks need all 359 intervals to be drawable.
func syntheticTraffic(t *testing.T, frames int, gaps bool) backend.Document {
	t.Helper()
	var d backend.Document
	if err := json.Unmarshal(trafficVectors(t)["zero-delta"], &d); err != nil {
		t.Fatal(err)
	}
	samples := []backend.Sample{d.History.Samples[0]}
	rx, tx := 0, 0
	for i := 1; i < frames; i++ {
		s := d.History.Samples[1]
		s.Generation = strings.Split(samples[0].Generation, ".")[0] + "." + strconv.Itoa(i+1)
		s.CounterCompleted = samples[0].CounterCompleted.Add(time.Duration(i) * 10 * time.Second)
		s.CounterStarted = s.CounterCompleted
		s.InterfaceCompleted = s.CounterCompleted
		s.InterfaceStarted = s.CounterCompleted
		received, sent := 1000000+(i%7)*200000, 350000+(i%4)*80000
		if i == 1 {
			received, sent = 0, 0
		}
		rx, tx = rx+received, tx+sent
		s.Totals = &backend.Totals{Received: strconv.Itoa(rx), Sent: strconv.Itoa(tx)}
		s.Delta = &backend.Delta{Totals: backend.Totals{Received: strconv.Itoa(received), Sent: strconv.Itoa(sent)}, Elapsed: "10000000000"}
		if gaps && (i == 10 || i == 11) {
			s.Continuity = "counter-unavailable"
			s.CounterStatus = "timeout"
			s.Totals = nil
			s.Delta = nil
		}
		if gaps && i == 12 {
			s.Continuity = "baseline"
			s.Delta = nil
		}
		samples = append(samples, s)
	}
	d.History.Samples = samples
	d.Observation.Generation = samples[frames-1].Generation
	d.Observation.Completed = samples[frames-1].CounterCompleted
	d.Observation.AsOf = d.Observation.Completed
	return d
}

// Explicit opt-in browser preview: synthetic values, no native reads or persistent service.
func TestTrafficBrowserPreview(t *testing.T) {
	if os.Getenv("ARXWALL_TRAFFIC_PREVIEW") != "1" {
		t.Skip("manual isolated preview")
	}
	h, _, _ := fixture(t)
	h.trafficPreview = &plotAssets
	d := syntheticTraffic(t, 25, true)
	h.backend = readerFunc(func(_ context.Context, _ string, _ url.Values) (backend.Document, error) { return d, nil })
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers(w)
		if h.asset(w, r) {
			return
		}
		if r.URL.Path != "/traffic" {
			r.URL.Path = "/traffic"
			r.URL.RawQuery = "interface=em0"
		}
		h.page(w, r, session{}, "Synthetic browser preview · no native traffic or browser authority")
	}))
	defer server.Close()
	fmt.Println("Synthetic preview:", server.URL)
	<-t.Context().Done()
}
