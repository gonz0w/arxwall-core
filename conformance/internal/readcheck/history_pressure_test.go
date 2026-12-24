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

func TestCounterAttemptLedgerRejectsUnboundedOrNonfixedEvents(t *testing.T) {
	for _, n := range []int{0, 1, 13, 4096} {
		count, ok := counterAttemptCount([]byte(strings.Repeat("C", n)))
		if !ok || count != n {
			t.Fatal("fixed events refused", n)
		}
	}
	for _, invalid := range []string{"C\n", "c", "C0", "C\x00", "Ctimeout", strings.Repeat("C", 4097)} {
		if _, ok := counterAttemptCount([]byte(invalid)); ok {
			t.Fatal("nonfixed or excessive ledger accepted")
		}
	}
}
func pressureReply(code int, body, retry string) response {
	return response{status: code, body: []byte(body), header: http.Header{"Content-Type": {"application/json"}, "Retry-After": {retry}}}
}
func TestPressureRefreshOracleRejectsScheduledAndMalformedThrottle(t *testing.T) {
	for _, tc := range []struct {
		r      response
		joined bool
	}{
		{pressureReply(202, `{"version":1,"result":"coalesced"}`, ""), true},
		{pressureReply(429, `{"version":1,"error":{"code":"refresh_throttled","message":"Refresh temporarily throttled."}}`, "2"), false},
	} {
		joined, ok := coalescedPressureResponse(tc.r)
		if !ok || joined != tc.joined {
			t.Fatal("honest admission refused")
		}
	}
	for _, r := range []response{
		pressureReply(202, `{"version":1,"result":"scheduled"}`, ""), pressureReply(202, `{"version":1,"result":"coalesced","extra":1}`, ""),
		pressureReply(429, `{"version":1,"error":{"code":"refresh_throttled","message":"fixed"}}`, "02"),
		pressureReply(429, `{"version":1,"error":{"code":"refresh_throttled","message":"fixed"}}`, "0"),
		pressureReply(429, `{"version":1,"error":{"code":"busy","message":"fixed"}}`, "2"),
		pressureReply(429, `{"version":1,"error":{"code":"refresh_throttled"}}`, "2"),
		pressureReply(503, `{"version":1,"error":{"code":"scheduler_stopped","message":"fixed"}}`, "2"),
		pressureReply(202, `{"version":true,"result":"coalesced"}`, ""),
	} {
		if _, ok := coalescedPressureResponse(r); ok {
			t.Fatal("false coalescing admitted")
		}
	}
}
func TestPressureRequiresActiveSingleAttemptAndExactFirstNullGap(t *testing.T) {
	before, _ := sourcePair(t)
	active := timingClone(t, before)
	for _, key := range []string{"os", "ipv4_routes", "ipv6_routes"} {
		active[key] = timingClone(t, before)["interfaces"]
	}
	obj(active["os"])["count"] = json.Number("1")
	obj(active["os"])["facts"] = object{"name": "OpenBSD", "release": "7.9", "architecture": "amd64"}
	obj(active["observation"])["collecting"] = true
	if !pressureActive(active, generation(before), 2, 3) {
		t.Fatal("honest active interval refused")
	}
	for _, n := range []int{0, 2, 4, 4097} {
		if pressureActive(active, generation(before), 2, n) {
			t.Fatal("wrong command count accepted", n)
		}
	}
	for _, key := range []string{"collecting", "stopped"} {
		v := timingClone(t, active)
		obj(v["observation"])[key] = key == "stopped"
		if pressureActive(v, generation(before), 2, 3) {
			t.Fatal("inactive owner accepted")
		}
	}
	if pressureActive(active, nextHistoryGeneration(generation(before)), 2, 3) {
		t.Fatal("publication changed inside burst")
	}
	failed := identityVectorNext(t, before, "baseline")
	points := obj(failed["history"])["samples"].([]any)
	p := obj(points[len(points)-1])
	p["counter_status"], p["continuity"], p["totals"], p["delta"] = "timeout", "counter-unavailable", nil, nil
	obj(failed["counters"])["latest_status"], obj(failed["counters"])["state"] = "timeout", "stale"
	failed = timingClone(t, failed)
	if !exactCounterFailureGap(before, failed, "timeout") {
		t.Fatal("exact first timeout gap refused")
	}
	for name, mutate := range map[string]func(object){
		"zero substituted": func(v object) {
			ps := obj(v["history"])["samples"].([]any)
			obj(ps[len(ps)-1])["totals"] = object{"received_bytes": "0", "sent_bytes": "0"}
		},
		"prefix changed": func(v object) { obj(obj(v["history"])["samples"].([]any)[0])["continuity"] = "identity-changed" },
		"wrong status":   func(v object) { obj(v["counters"])["latest_status"] = "limit-exceeded" },
	} {
		v := timingClone(t, failed)
		mutate(v)
		if exactCounterFailureGap(before, v, "timeout") {
			t.Fatal("false first gap accepted", name)
		}
	}
	later := identityVectorNext(t, failed, "baseline")
	if exactCounterFailureGap(before, later, "timeout") {
		t.Fatal("skipped first publication accepted")
	}
}
func TestPinnedPressureBurstActuallyOverlapsAndRejectsFalseResults(t *testing.T) {
	for _, mode := range []string{"valid", "all-throttled", "scheduled", "changed-counter"} {
		t.Run(mode, func(t *testing.T) {
			before, raw := sourcePair(t)
			old, _ := json.Marshal(before)
			counters, _ := json.Marshal(raw)
			if mode == "changed-counter" {
				changed := timingClone(t, raw)
				obj(obj(changed["page"])["items"].([]any)[1])["sent_bytes"] = "1"
				counters, _ = json.Marshal(changed)
			}
			var arrivals, reads, refreshes atomic.Int32
			barrier := make(chan struct{})
			var once sync.Once
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Content-Type", "application/json")
				if arrivals.Add(1) >= 13 {
					once.Do(func() { close(barrier) })
				}
				select {
				case <-barrier:
				case <-r.Context().Done():
					return
				}
				if r.Method == "POST" {
					n := refreshes.Add(1)
					if mode == "scheduled" {
						w.WriteHeader(202)
						w.Write([]byte(`{"version":1,"result":"scheduled"}`))
						return
					}
					if mode == "all-throttled" || n != 1 {
						w.Header().Set("Retry-After", "2")
						w.WriteHeader(429)
						w.Write([]byte(`{"version":1,"error":{"code":"refresh_throttled","message":"fixed"}}`))
						return
					}
					w.WriteHeader(202)
					w.Write([]byte(`{"version":1,"result":"coalesced"}`))
					return
				}
				reads.Add(1)
				if strings.HasSuffix(r.URL.Path, "/history") {
					w.Write(old)
				} else {
					w.Write(counters)
				}
			}))
			defer server.Close()
			client := newClient(strings.TrimPrefix(server.URL, "http://"), "fixture-token", false)
			got := pinnedPressureBurst(context.Background(), client, before, raw)
			if got != (mode == "valid") || refreshes.Load() != 3 {
				t.Fatal("false burst result", mode, got, refreshes.Load())
			}
			if mode == "valid" && reads.Load() != 20 {
				t.Fatal("not every pinned read executed")
			}
		})
	}
}

func TestRefreshRespectsBoundedThrottleWithoutMaskingRefusals(t *testing.T) {
	for _, mode := range []string{"retry", "exhausted", "cancelled", "busy", "malformed-delay", "unsupported-delay", "unknown-result"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := calls.Add(1)
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Content-Type", "application/json")
				if r.Method != "POST" || r.Header.Get("X-Arxwall-Request") != "1" {
					t.Error("wrong explicit refresh request")
				}
				if mode == "unknown-result" {
					w.WriteHeader(202)
					w.Write([]byte(`{"version":1,"result":"other"}`))
					return
				}
				if mode == "retry" && n == 2 {
					w.WriteHeader(202)
					w.Write([]byte(`{"version":1,"result":"scheduled"}`))
					return
				}
				retry := "1"
				if mode == "malformed-delay" {
					retry = "01"
				}
				if mode == "unsupported-delay" {
					retry = "3"
				}
				w.Header().Set("Retry-After", retry)
				w.WriteHeader(429)
				code := "refresh_throttled"
				if mode == "busy" {
					code = "busy"
				}
				json.NewEncoder(w).Encode(object{"version": 1, "error": object{"code": code, "message": "fixed"}})
			}))
			defer server.Close()
			client := newClient(strings.TrimPrefix(server.URL, "http://"), "fixture-token", false)
			ctx := context.Background()
			if mode == "cancelled" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 100*time.Millisecond)
				defer cancel()
			}
			start := time.Now()
			got := refreshObservation(ctx, client)
			if got != (mode == "retry") {
				t.Fatal("wrong throttle outcome", mode)
			}
			expected := int32(1)
			if mode == "retry" {
				expected = 2
				if time.Since(start) < time.Second {
					t.Fatal("Retry-After ignored")
				}
			}
			if mode == "exhausted" {
				expected = 3
			}
			if calls.Load() != expected {
				t.Fatal("refusal silently retried", mode, calls.Load())
			}
		})
	}
}

func TestPressureSetupWaitsForOnePassivePublication(t *testing.T) {
	fixtures, err := fixtureDocuments("management-v1-examples.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"idle", "skipped", "active", "stopped", "restarted"} {
		t.Run(mode, func(t *testing.T) {
			v, err := decode(fixtures["summary"])
			if err != nil || !summary(v) {
				t.Fatal("summary fixture")
			}
			anchor := generation(v)
			next := nextHistoryGeneration(anchor)
			o := obj(v["observation"])
			o["collecting"] = true
			first, _ := json.Marshal(v)
			o["generation"], o["collecting"] = next, false
			switch mode {
			case "skipped":
				o["generation"] = nextHistoryGeneration(next)
			case "active":
				o["collecting"] = true
			case "stopped":
				o["stopped"] = true
			case "restarted":
				o["generation"] = strings.Repeat("e", 32) + ".1"
			}
			second, _ := json.Marshal(v)
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.URL.RequestURI() != "/api/v1/observations/current" {
					t.Error("unexpected setup request")
				}
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Content-Type", "application/json")
				if calls.Add(1) == 1 {
					w.Write(first)
				} else {
					w.Write(second)
				}
			}))
			defer server.Close()
			client := newClient(strings.TrimPrefix(server.URL, "http://"), "fixture-token", false)
			got, err := pressureTick(context.Background(), client, anchor)
			if calls.Load() != 2 || (err == nil) != (mode == "idle") || err == nil && got != next {
				t.Fatal("wrong passive publication decision", mode, calls.Load(), err)
			}
		})
	}
}

func TestSustainedRoundDrainsReadersAndRefusesChangedPin(t *testing.T) {
	for _, change := range []bool{false, true} {
		_, raw := sourcePair(t)
		body, _ := json.Marshal(raw)
		var reads, posts atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Type", "application/json")
			if r.Method == "POST" {
				posts.Add(1)
				w.WriteHeader(202)
				w.Write([]byte(`{"version":1,"result":"scheduled"}`))
				return
			}
			if r.URL.Query().Get("generation") != generation(raw) {
				t.Error("wrong pin")
			}
			if reads.Add(1) == 8 && change {
				w.Write([]byte("{}"))
				return
			}
			w.Write(body)
		}))
		a := newClient(strings.TrimPrefix(server.URL, "http://"), "fixture-token", false)
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		ok := sustainedRound(ctx, a, raw)
		cancel()
		server.Close()
		if ok == change || reads.Load() != 8 || posts.Load() != 1 {
			t.Fatal("incomplete or false round", ok, reads.Load(), posts.Load())
		}
	}
}
