// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestNTPDRefusalRequiresActualIdentitySendAndNoFactClosure(t *testing.T) {
	sample := `{"version":1,"kind":"ntpd-admission-refusal","profile":"allowed","mode":"rights-125","connected":true,"identity_checked":true,"sent_rights":125,"sent_bytes":8,"early_close":false,"bytes_received":0,"closure":"reset","elapsed_ms":17}`
	if !ntpdRefusal([]byte(sample), "allowed", "rights-125", 125) {
		t.Fatal("valid sent/closed control refused")
	}
	for _, mutate := range []func(object){
		func(v object) { v["connected"] = false }, func(v object) { v["identity_checked"] = false },
		func(v object) { v["bytes_received"] = json.Number("1") }, func(v object) { v["sent_rights"] = json.Number("128") },
		func(v object) { v["sent_rights"] = true }, func(v object) { v["closure"] = "timeout" },
		func(v object) { v["elapsed_ms"] = json.Number("2500") }, func(v object) { v["elapsed_ms"] = json.Number("-1") },
		func(v object) { v["profile"] = "root" }, func(v object) { v["mode"] = "peer" },
	} {
		v, _ := decode([]byte(sample))
		mutate(v)
		data, _ := json.Marshal(v)
		if ntpdRefusal(data, "allowed", "rights-125", 125) {
			t.Fatal("false refusal evidence qualified")
		}
	}
	peer := strings.Replace(strings.Replace(strings.Replace(sample, `"profile":"allowed"`, `"profile":"wrong-gid"`, 1), `"mode":"rights-125"`, `"mode":"peer"`, 1), `"sent_rights":125`, `"sent_rights":0`, 1)
	if !ntpdRefusal([]byte(peer), "wrong-gid", "peer", 0) {
		t.Fatal("complete valid wrong-peer request rejected")
	}
	early := strings.Replace(strings.Replace(peer, `"sent_bytes":8`, `"sent_bytes":0`, 1), `"early_close":false`, `"early_close":true`, 1)
	if !ntpdRefusal([]byte(early), "wrong-gid", "peer", 0) {
		t.Fatal("actual early close refused")
	}
	for _, bad := range []string{strings.Replace(peer, `"sent_bytes":8`, `"sent_bytes":0`, 1), strings.Replace(early, `"elapsed_ms":17`, `"elapsed_ms":750`, 1), strings.Replace(early, `"sent_bytes":0`, `"sent_bytes":4`, 1)} {
		if ntpdRefusal([]byte(bad), "wrong-gid", "peer", 0) {
			t.Fatal("framing timeout or incomplete request passed as caller denial")
		}
	}
	preflight := []byte(`{"version":1,"kind":"ntpd-admission-rights-preflight","one_round_trip":true,"rights_125_round_trip":true,"rights_128_e2big":true}`)
	if !ntpdPreflight(preflight) || ntpdPreflight([]byte(strings.Replace(string(preflight), `"rights_128_e2big":true`, `"rights_128_e2big":false`, 1))) {
		t.Fatal("actual delivery/native limit gate weakened")
	}
}
func TestNTPDCredentialsHaveFixedPrimaryAndSupplementaryAdmissionProfiles(t *testing.T) {
	for _, p := range append([]string{"allowed"}, ntpdWrongProfiles...) {
		c := ntpdCredential(p)
		if c == nil {
			t.Fatal(p)
		}
		if p == "allowed" && (c.Uid != 65534 || c.Gid != 65534 || len(c.Groups) != 0) {
			t.Fatal("allowed identity changed")
		}
		if (p == "wrong-gid" || p == "wrong-uid-supplementary") && (c.Gid != 65533 || len(c.Groups) != 1 || c.Groups[0] != 65534) {
			t.Fatal("group traversal seam changed")
		}
	}
	if ntpdCredential("65534") != nil {
		t.Fatal("dynamic identity accepted")
	}
}
func TestNTPDRefreshCohortAcceptsOnlyTypedScheduledCoalescedAndThrottled(t *testing.T) {
	for _, kind := range []string{"scheduled", "coalesced"} {
		r := response{status: 202, body: []byte(`{"version":1,"result":"` + kind + `"}`), header: http.Header{"Content-Type": {"application/json"}}}
		if got, ok := ntpdRefreshOutcome(r); !ok || got != kind {
			t.Fatal(kind)
		}
		r.body = []byte(`{"version":1,"result":"` + kind + `","extra":true}`)
		if _, ok := ntpdRefreshOutcome(r); ok {
			t.Fatal("extra successful fields accepted")
		}
	}
	if _, ok := ntpdRefreshOutcome(response{status: 202, body: []byte(`{"version":1,"result":"busy"}`)}); ok {
		t.Fatal("busy counted as coalesced")
	}
}
func TestNTPDBarrierCohortJoinsPeerReadsRefreshesAndRejectsFalseFacts(t *testing.T) {
	for _, bad := range []string{"", "changed-fact", "invalid-refresh", "peer-failed", "canceled"} {
		t.Run(bad, func(t *testing.T) {
			vectors, _ := namedVectors()
			want, _ := decode(vectors[0].Response)
			body, _ := json.Marshal(want)
			if bad == "changed-fact" {
				v, _ := decode(body)
				obj(v["checks"].([]any)[0])["result"] = "unsatisfied"
				body, _ = json.Marshal(v)
			}
			var mu sync.Mutex
			arrivals, refreshes, peers, reads := 0, 0, 0, 0
			all := make(chan struct{})
			arrive := func() {
				mu.Lock()
				arrivals++
				if arrivals == 32 {
					close(all)
				}
				mu.Unlock()
				select {
				case <-all:
				case <-time.After(2 * time.Second):
				}
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				arrive()
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Content-Type", "application/json")
				if r.Header.Get("Authorization") != "Bearer synthetic" {
					w.WriteHeader(401)
					return
				}
				if r.Method == "POST" {
					mu.Lock()
					refreshes++
					n := refreshes
					mu.Unlock()
					if bad == "invalid-refresh" {
						_, _ = w.Write([]byte(`{"version":1,"result":"busy"}`))
						return
					}
					if n <= 6 {
						w.WriteHeader(202)
						_, _ = w.Write([]byte(`{"version":1,"result":"coalesced"}`))
					} else {
						w.Header().Set("Retry-After", "2")
						w.WriteHeader(429)
						_, _ = w.Write([]byte(`{"version":1,"error":{"code":"refresh_throttled","message":"Refresh temporarily throttled."}}`))
					}
					return
				}
				mu.Lock()
				reads++
				mu.Unlock()
				_, _ = w.Write(body)
			}))
			defer server.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if bad == "canceled" {
				cancel()
			}
			actual, e := ntpdAdmissionCohort(ctx, newClient(strings.TrimPrefix(server.URL, "http://"), "synthetic", false), want, func(ctx context.Context, p, m string, n int) bool {
				arrive()
				mu.Lock()
				peers++
				mu.Unlock()
				return bad != "peer-failed" && ctx.Err() == nil && ntpdCredential(p) != nil && m == "peer" && n == 0
			})
			if bad == "" {
				if e != nil || actual.WrongPeers != 8 || actual.PinnedReads != 16 || actual.Coalesced != 6 || actual.Throttled != 2 || !actual.Bounded {
					t.Fatal(actual, e)
				}
			} else if e == nil {
				t.Fatal("invalid cohort qualified", bad)
			}
			mu.Lock()
			defer mu.Unlock()
			if bad != "canceled" && (arrivals != 32 || refreshes != 8 || peers != 8 || reads != 16) {
				t.Fatal("cohort returned before all participants joined", arrivals, refreshes, peers, reads)
			}
		})
	}
}
