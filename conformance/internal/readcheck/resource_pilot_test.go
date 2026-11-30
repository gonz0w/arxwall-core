// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestResourcePilotAccountingUsesSameOwnedLifetimeAndOutwardTimeBounds(t *testing.T) {
	sample, _ := childResourceFrame([]byte(childResourceFixture()))
	t0 := time.Now()
	a := timedResource{sample, t0, t0.Add(2 * time.Millisecond)}
	b := timedResource{sample, t0.Add(resourceIdle + 2*time.Millisecond), t0.Add(resourceIdle + 4*time.Millisecond)}
	b.sample.user += 1000000
	b.sample.cpu += 1000000
	b.sample.child += 500000
	v, ok := resourceInterval("core", a, b, 32767)
	if !ok || v.LowerUS != 300000000 || v.UpperUS != 300004001 || v.CPU != 1000000 || v.LowerPPM != 3333 || v.UpperPPM != 3334 || v.RSS != sample.rss || v.Child != 500000 || v.Accounted != 1500000 || v.AccountedLowerPPM != 4999 || v.AccountedUpperPPM != 5000 {
		t.Fatal("native CPU delta or conservative denominator changed", v, ok)
	}
	for name, mutate := range map[string]func(*timedResource){
		"replaced":            func(x *timedResource) { x.sample.identity[1]++ },
		"privileged":          func(x *timedResource) { x.sample.ids[5] = 0 },
		"decreasing":          func(x *timedResource) { x.sample.user = 0 },
		"decreasing children": func(x *timedResource) { x.sample.child = 0 },
		"overflow children":   func(x *timedResource) { x.sample.child += 3600000001 },
		"overflow combined":   func(x *timedResource) { x.sample.child += 3599000001 },
		"short interval":      func(x *timedResource) { x.before = x.before.Add(-time.Microsecond) },
		"unbounded interval":  func(x *timedResource) { x.after = x.after.Add(time.Minute) },
		"inverted bracket":    func(x *timedResource) { x.after = x.before.Add(-time.Second) },
		"overflow cpu":        func(x *timedResource) { x.sample.cpu += 3600000001; x.sample.user += 3600000001 },
	} {
		t.Run(name, func(t *testing.T) {
			bad := b
			mutate(&bad)
			if _, ok := resourceInterval("core", a, bad, 32767); ok {
				t.Fatal("invalid native interval accepted")
			}
		})
	}
	zero := a
	zero.before = b.before
	zero.after = b.after
	if v, ok := resourceInterval("core", a, zero, 32767); !ok || v.CPU != 0 || v.UpperPPM != 0 || v.Child != 0 || v.Accounted != 0 || v.AccountedUpperPPM != 0 {
		t.Fatal("complete zero CPU lost")
	}
}

func TestResourcePilotPercentilesIncludeAllDurationsWithoutTrimmingOrAveraging(t *testing.T) {
	samples := make([]time.Duration, 200)
	for i := range samples {
		samples[i] = time.Duration(200-i) * time.Millisecond
	}
	original := append([]time.Duration(nil), samples...)
	v, ok := resourceLatency("full", samples, time.Second)
	if !ok || v.Minimum != 1000000 || v.P50 != 100000000 || v.P95 != 190000000 || v.Maximum != 200000000 || !reflect.DeepEqual(samples, original) || v.Durations[0] != 200000000 {
		t.Fatal("nearest ranks or original complete distribution changed")
	}
	for _, bad := range [][]time.Duration{nil, samples[:199], append(samples, time.Second), append([]time.Duration{0}, samples[1:]...), append([]time.Duration{-1}, samples[1:]...)} {
		if _, ok := resourceLatency("full", bad, time.Second); ok {
			t.Fatal("missing/extra/zero/negative duration accepted")
		}
	}
	if _, ok := resourceLatency("full", samples, time.Millisecond); ok {
		t.Fatal("request longer than cohort accepted")
	}
	if _, ok := resourceLatency("other", samples, time.Second); ok {
		t.Fatal("unknown cohort accepted")
	}
}

func staleResourceHTML() string {
	return strings.Replace(strings.Replace(disabledPFHTML, `<span class="badge">ready</span>`, `<span class="badge">stale</span>`, 1), "</section>", "<p>These are retained PF readings.</p></section>", 1)
}
func resourceFragmentHTML(body string) string {
	return `<main id="workspace"><form id="reload-view"></form>` + body + `</main>`
}
func TestResourcePilotPageRequiresSelectedFactsModeAndBracketedFreshness(t *testing.T) {
	selected := pfExample(t, "ready-disabled-zero")
	at := timeValue(obj(selected["pf"])["facts_completed"])
	full := response{status: 200, header: http.Header{"Content-Type": {"text/html; charset=utf-8"}}, body: []byte("<!doctype html>" + disabledPFHTML)}
	if !pfPageDuring(full, selected, at, at.Add(time.Second), false) {
		t.Fatal("exact full page refused")
	}
	if pfPageDuring(full, selected, at, at.Add(time.Second), true) {
		t.Fatal("full response substituted for fragment")
	}
	full.body = []byte(resourceFragmentHTML(staleResourceHTML()))
	full.header.Set("X-Arxwall-Fragment", "workspace")
	if !pfPageDuring(full, selected, at.Add(29*time.Second), at.Add(31*time.Second), true) {
		t.Fatal("freshness boundary crossing refused")
	}
	if pfPageDuring(full, selected, at, at.Add(time.Second), true) {
		t.Fatal("unearned stale accepted")
	}
	full.body = []byte(strings.Replace(resourceFragmentHTML(staleResourceHTML()), `<dd class="mono">0</dd>`, `<dd class="mono">1</dd>`, 1))
	if pfPageDuring(full, selected, at.Add(time.Minute), at.Add(time.Minute+time.Second), true) {
		t.Fatal("corrupt native count accepted")
	}
	full.body = []byte(resourceFragmentHTML(staleResourceHTML()))
	full.header.Del("X-Arxwall-Fragment")
	if pfPageDuring(full, selected, at.Add(time.Minute), at.Add(time.Minute+time.Second), true) {
		t.Fatal("missing fragment response marker accepted")
	}
}

func TestResourcePilotCohortCountsEveryReaderAndRefusesAnyFailedResponse(t *testing.T) {
	var calls atomic.Int32
	var fail atomic.Bool
	selected := pfExample(t, "ready-disabled-zero")
	// Keep the actual-clock request test independent of the public example date.
	stamp := time.Now().UTC().Add(-time.Minute).Truncate(time.Second).Format(time.RFC3339)
	for _, key := range []string{"attempt_started", "attempt_completed", "facts_started", "facts_completed"} {
		obj(selected["pf"])[key] = stamp
	}
	for _, key := range []string{"started", "completed", "as_of"} {
		obj(selected["observation"])[key] = stamp
	}
	body := strings.ReplaceAll(staleResourceHTML(), "2026-10-08 00:00:00 UTC", displayedTime(stamp))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count := calls.Add(1)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Query().Get("generation") != generation(selected) || r.Header.Get("Authorization") != "Bearer synthetic" {
			w.WriteHeader(401)
			return
		}
		if fail.Load() && count == resourceReaders+1 {
			w.WriteHeader(503)
			return
		}
		// Match the Console contract: HX-Request alone falls back to full HTML.
		if r.Header.Get("HX-Request") != "true" || r.Header.Get("HX-Target") != "workspace" {
			_, _ = w.Write([]byte("<!doctype html>"))
			_, _ = w.Write([]byte(body))
			return
		}
		if r.Header.Get("Sec-Fetch-Site") != "same-origin" {
			w.WriteHeader(403)
			return
		}
		w.Header().Set("X-Arxwall-Fragment", "workspace")
		_, _ = w.Write([]byte(resourceFragmentHTML(body)))
	}))
	defer server.Close()
	clients := make([]*client, resourceReaders)
	for i := range clients {
		clients[i] = newClient(strings.TrimPrefix(server.URL, "http://"), "synthetic", true)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, fragment := range []bool{false, true} {
		calls.Store(0)
		result, ok := resourceCohort(ctx, clients, selected, fragment)
		if !ok || result.Samples != 200 || calls.Load() != 210 {
			t.Fatal("not all ten warmups and 200 requests were counted", calls.Load())
		}
	}
	fail.Store(true)
	calls.Store(0)
	if _, ok := resourceCohort(ctx, clients, selected, false); ok {
		t.Fatal("failed request dropped from latency distribution")
	}
	cancelled, stop := context.WithCancel(ctx)
	stop()
	if _, ok := resourceCohort(cancelled, clients, selected, false); ok {
		t.Fatal("cancelled cohort accepted")
	}
}
func TestResourcePilotRejectsRestartOrInsufficientPeriodicPublications(t *testing.T) {
	prefix := "01000000000000000000000000000000."
	if n, ok := resourceGenerationAdvance(prefix+"1", prefix+"31"); !ok || n != 30 {
		t.Fatal("periodic advance refused")
	}
	for _, pair := range [][2]string{{prefix + "31", prefix + "1"}, {prefix + "1", prefix + "20"}, {prefix + "01", prefix + "31"}, {prefix + "1", "02000000000000000000000000000000.31"}, {"bad", prefix + "31"}} {
		if _, ok := resourceGenerationAdvance(pair[0], pair[1]); ok {
			t.Fatal("restart/insufficient/malformed publication advance accepted")
		}
	}
}
