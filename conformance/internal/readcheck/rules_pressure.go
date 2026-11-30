// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"
)

const rulePressureCheck = "rules-active-coalesced-throttled-refresh-and-pinned-read-cohort"

// Only counts and fixed outcomes leave the private native controller.
type RulePressureEvidence struct {
	RefreshRequests int  `json:"refresh_requests"`
	Coalesced       int  `json:"coalesced"`
	Throttled       int  `json:"throttled"`
	PinnedReads     int  `json:"pinned_reads"`
	PageCount       int  `json:"page_count"`
	Bounded         bool `json:"bounded"`
}

type rulePressurePage struct {
	path string
	want object
}

// Prepare every actual cursor page before the Core pause and fixed worker start.
// Match their joined rows against the independently bracketed native predecessor.
func rulePressurePages(ctx context.Context, a *client, baseline object) ([]rulePressurePage, error) {
	expected, _, e := rulePage(baseline, generation(baseline))
	if e != nil || len(expected) != 3 {
		return nil, errContract
	}
	path := ruleResource + "?generation=" + url.QueryEscape(generation(baseline)) + "&limit=1"
	pages := []rulePressurePage{}
	for i := range expected {
		v, e := api(a, ctx, path, 200)
		rows, next, pe := rulePage(v, generation(baseline))
		if e != nil || pe != nil || len(rows) != 1 || !reflect.DeepEqual(rows[0], expected[i]) || obj(v["page"])["offset"] != json.Number(strconv.Itoa(i)) || obj(v["page"])["limit"] != json.Number("1") {
			return nil, errContract
		}
		for _, k := range []string{"count", "latest_status", "attempt_started", "attempt_completed", "facts_started", "facts_completed"} {
			if !reflect.DeepEqual(obj(v["section"])[k], obj(baseline["section"])[k]) {
				return nil, errContract
			}
		}
		if v["scope"] != baseline["scope"] || v["scanned"] != baseline["scanned"] || (next == "") != (i == len(expected)-1) {
			return nil, errContract
		}
		pages = append(pages, rulePressurePage{path, v})
		path = ruleResource + "?cursor=" + url.QueryEscape(next)
	}
	return pages, nil
}

func rulePressureRefresh(r response) (string, bool) {
	if !strings.HasPrefix(r.header.Get("Content-Type"), "application/json") {
		return "", false
	}
	v, e := decode(r.body)
	if e != nil || v["version"] != json.Number("1") || len(v) != 2 {
		return "", false
	}
	if r.status == 202 && v["result"] == "coalesced" {
		return "coalesced", true
	}
	err := obj(v["error"])
	if r.status == 429 && r.header.Get("Retry-After") == "2" && len(err) == 2 && err["code"] == "refresh_throttled" && err["message"] == "Refresh temporarily throttled." {
		return "throttled", true
	}
	return "", false
}

func rulePressureRead(want, got object) bool {
	if !rulePinnedWorkerFacts(want, got) || obj(got["observation"])["collecting"] != true || obj(got["observation"])["stopped"] != false {
		return false
	}
	for _, k := range []string{"started", "completed", "routing_table"} {
		if !reflect.DeepEqual(obj(want["observation"])[k], obj(got["observation"])[k]) {
			return false
		}
	}
	return !timeValue(obj(got["observation"])["as_of"]).Before(timeValue(obj(want["observation"])["as_of"]))
}

// All 32 goroutines report ready before release. Completion is bounded to one
// second, inside the real supervisor's unchanged three-second collection budget.
// A prepared barrier is not simultaneous handler/socket residency or fairness.
func rulePressureCohort(ctx context.Context, a *client, pages []rulePressurePage) (RulePressureEvidence, error) {
	if len(pages) != 3 {
		return RulePressureEvidence{}, errContract
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	start, ready, results := make(chan struct{}), make(chan struct{}, 32), make(chan string, 32)
	var done sync.WaitGroup
	for i := range 32 {
		done.Go(func() {
			ready <- struct{}{}
			select {
			case <-start:
			case <-ctx.Done():
				results <- "failed"
				return
			}
			if i < 24 {
				r, e := a.request(ctx, "POST", "/api/v1/refresh", "", http.Header{"X-Arxwall-Request": {"1"}})
				kind, ok := rulePressureRefresh(r)
				if e != nil || !ok {
					results <- "failed"
					return
				}
				results <- kind
				return
			}
			p := pages[(i-24)%len(pages)]
			v, e := api(a, ctx, p.path, 200)
			if e != nil || !rulePressureRead(p.want, v) {
				results <- "failed"
				return
			}
			results <- "read"
		})
	}
	for range 32 {
		<-ready
	}
	started := time.Now()
	timer := time.AfterFunc(time.Second, cancel)
	close(start)
	done.Wait()
	timer.Stop()
	close(results)
	out := RulePressureEvidence{RefreshRequests: 24, PageCount: 3}
	for result := range results {
		switch result {
		case "coalesced":
			out.Coalesced++
		case "throttled":
			out.Throttled++
		case "read":
			out.PinnedReads++
		default:
			return RulePressureEvidence{}, errContract
		}
	}
	if ctx.Err() != nil || time.Since(started) > time.Second || out.Coalesced == 0 || out.Throttled == 0 || out.Coalesced+out.Throttled != 24 || out.PinnedReads != 8 {
		return RulePressureEvidence{}, errContract
	}
	out.Bounded = true
	return out, nil
}
