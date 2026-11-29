// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRulePressureRefreshRejectsScheduledBusyAndMalformedOutcomes(t *testing.T) {
	good := response{status: 202, header: http.Header{"Content-Type": {"application/json"}}, body: []byte(`{"version":1,"result":"coalesced"}`)}
	if kind, ok := rulePressureRefresh(good); !ok || kind != "coalesced" {
		t.Fatal("coalesced reply refused")
	}
	throttled := response{status: 429, header: http.Header{"Content-Type": {"application/json"}, "Retry-After": {"2"}}, body: []byte(`{"version":1,"error":{"code":"refresh_throttled","message":"Refresh temporarily throttled."}}`)}
	if kind, ok := rulePressureRefresh(throttled); !ok || kind != "throttled" {
		t.Fatal("exact throttle refused")
	}
	for _, body := range []string{`{"version":1,"result":"scheduled"}`, `{"version":1,"result":"stopped"}`, `{"version":true,"result":"coalesced"}`, `{"version":1,"result":"coalesced","extra":1}`, `{}`, string(good.body) + `{}`} {
		r := good
		r.body = []byte(body)
		if _, ok := rulePressureRefresh(r); ok {
			t.Fatal("unqualified refresh accepted")
		}
	}
	for _, r := range []response{{status: 200, header: good.header, body: good.body}, {status: 202, header: http.Header{}, body: good.body}, {status: 429, header: throttled.header, body: []byte(`{"version":1,"error":{"code":"busy","message":"Management is busy."}}`)}, {status: 429, header: good.header, body: throttled.body}} {
		if _, ok := rulePressureRefresh(r); ok {
			t.Fatal("wrong status/type/throttle accepted")
		}
	}
}

func TestRulePressureReadRequiresActiveExactPinnedFactsAndHonestAge(t *testing.T) {
	want, _ := publicWorkerFailureExample(t)
	raw, _ := json.Marshal(want)
	good, _ := decode(raw)
	obj(good["observation"])["collecting"] = true
	if !rulePressureRead(want, good) {
		t.Fatal("active pinned facts refused")
	}
	for _, mutate := range []func(object){
		func(v object) { obj(v["observation"])["collecting"] = false },
		func(v object) { obj(v["observation"])["stopped"] = true },
		func(v object) { obj(v["observation"])["generation"] = "01000000000000000000000000000000.2" },
		func(v object) { obj(v["observation"])["started"] = "2026-10-07T00:00:00Z" },
		func(v object) { obj(v["observation"])["as_of"] = "2026-10-07T00:00:00Z" },
		func(v object) { obj(v["section"])["facts_completed"] = "2026-10-07T00:00:00Z" },
		func(v object) { obj(v["section"])["count"] = json.Number("0") },
		func(v object) { obj(v["page"])["next_cursor"] = "substituted" },
		func(v object) { obj(v["page"])["items"].([]any)[0].(map[string]any)["bytes_in"] = "0" },
	} {
		v, _ := decode(raw)
		obj(v["observation"])["collecting"] = true
		mutate(v)
		if rulePressureRead(want, v) {
			t.Fatal("altered/inactive selected facts accepted")
		}
	}
	obj(good["observation"])["as_of"] = "2026-10-08T00:01:00Z"
	if rulePressureRead(want, good) {
		t.Fatal("expired ready facts accepted")
	}
	obj(good["section"])["state"] = "stale"
	if !rulePressureRead(want, good) {
		t.Fatal("honest freshness projection refused")
	}
}

func TestRulePressurePreparedCohortRequiresBothOutcomesAndAllReads(t *testing.T) {
	want, _ := publicWorkerFailureExample(t)
	raw, _ := json.Marshal(want)
	active, _ := decode(raw)
	obj(active["observation"])["collecting"] = true
	for _, mode := range []string{"mixed", "scheduled", "all-coalesced", "all-throttled", "changed-page"} {
		t.Run(mode, func(t *testing.T) {
			var arrivals, posts atomic.Int32
			release := make(chan struct{})
			var once sync.Once
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if arrivals.Add(1) == 32 {
					once.Do(func() { close(release) })
				}
				select {
				case <-release:
				case <-r.Context().Done():
					return
				}
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Content-Type", "application/json")
				if r.Method == "POST" {
					if r.Header.Get("Authorization") != "Bearer synthetic-credential" || r.Header.Get("X-Arxwall-Request") != "1" || r.URL.Path != "/api/v1/refresh" {
						w.WriteHeader(403)
						return
					}
					if n := posts.Add(1); mode == "all-throttled" || (n > 5 && mode != "all-coalesced") {
						w.Header().Set("Retry-After", "2")
						w.WriteHeader(429)
						_, _ = w.Write([]byte(`{"version":1,"error":{"code":"refresh_throttled","message":"Refresh temporarily throttled."}}`))
						return
					}
					result := "coalesced"
					if mode == "scheduled" {
						result = "scheduled"
					}
					w.WriteHeader(202)
					_ = json.NewEncoder(w).Encode(object{"version": 1, "result": result})
					return
				}
				if mode == "changed-page" {
					_ = json.NewEncoder(w).Encode(want) // collecting=false
					return
				}
				_ = json.NewEncoder(w).Encode(active)
			}))
			defer srv.Close()
			a := newClient(strings.TrimPrefix(srv.URL, "http://"), "synthetic-credential", false)
			pages := []rulePressurePage{{"/page0", want}, {"/page1", want}, {"/page2", want}}
			got, e := rulePressureCohort(context.Background(), a, pages)
			if mode == "mixed" {
				if e != nil || got != (RulePressureEvidence{24, 5, 19, 8, 3, true}) || arrivals.Load() != 32 {
					t.Fatal("complete prepared cohort refused", e, got)
				}
			} else if e == nil {
				t.Fatal("incomplete/incorrect cohort qualified")
			}
		})
	}
}

func TestRulePressureCancelsAndJoinsEveryOwnedRequest(t *testing.T) {
	var live atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		live.Add(1)
		defer live.Add(-1)
		<-r.Context().Done()
	}))
	defer srv.Close()
	a := newClient(strings.TrimPrefix(srv.URL, "http://"), "", false)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, e := rulePressureCohort(ctx, a, make([]rulePressurePage, 3)); e == nil {
		t.Fatal("cancelled cohort qualified")
	}
	// Server shutdown joins its cancelled handlers; client requests are already joined.
	srv.Close()
	if live.Load() != 0 {
		t.Fatal("request handlers survived shutdown")
	}
}

func TestPFRefreshUsesBoundedPublicThrottlePacing(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(429)
			_, _ = w.Write([]byte(`{"version":1,"error":{"code":"refresh_throttled","message":"Refresh temporarily throttled."}}`))
			return
		}
		w.WriteHeader(202)
		_, _ = w.Write([]byte(`{"version":1,"result":"scheduled"}`))
	}))
	defer srv.Close()
	a := newClient(strings.TrimPrefix(srv.URL, "http://"), "", false)
	s := suite{ctx: context.Background()}
	started := time.Now()
	if !s.pfRefresh(a) || calls.Load() != 2 || time.Since(started) < time.Second {
		t.Fatal("public throttle was rejected, bypassed or not bounded")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s.ctx = ctx
	if s.pfRefresh(a) {
		t.Fatal("cancelled explicit refresh accepted")
	}
}
