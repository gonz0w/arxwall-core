// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func counterAttemptCount(data []byte) (int, bool) {
	if len(data) > 4096 {
		return 0, false
	}
	for _, b := range data {
		if b != 'C' {
			return 0, false
		}
	}
	return len(data), true
}
func nativeCounterAttempts() (int, bool) {
	f, e := os.OpenFile(historyJail+"/counter-attempts", os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return 0, false
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return 0, false
	}
	authority, ok := st.Sys().(*syscall.Stat_t)
	if !ok || authority.Uid != 32767 || authority.Gid != 32767 || authority.Nlink != 1 {
		return 0, false
	}
	data, e := io.ReadAll(io.LimitReader(f, 4097))
	if e != nil {
		return 0, false
	}
	return counterAttemptCount(data)
}
func coalescedPressureResponse(r response) (coalesced bool, valid bool) {
	if !strings.HasPrefix(r.header.Get("Content-Type"), "application/json") {
		return false, false
	}
	v, e := decode(r.body)
	if e != nil || len(v) != 2 {
		return false, false
	}
	if r.status == 202 {
		return v["result"] == "coalesced", v["result"] == "coalesced"
	}
	if r.status != 429 || !apiFailure(v, "refresh_throttled") {
		return false, false
	}
	seconds, e := strconv.Atoi(r.header.Get("Retry-After"))
	err := obj(v["error"])
	return false, e == nil && seconds > 0 && seconds <= 60 && strconv.Itoa(seconds) == r.header.Get("Retry-After") && len(err) == 2 && text(err["message"]) != ""
}

// A bounded pressure burst can consume the public refresh limiter. Honor at
// most two one/two-second throttle delays for subsequent explicit refreshes.
// Other refusals, malformed delays and exhausted retries remain failures.
func refreshObservation(ctx context.Context, c *client) bool {
	for attempt := 0; attempt < 3; attempt++ {
		r, e := c.request(ctx, "POST", "/api/v1/refresh", "", http.Header{"X-Arxwall-Request": {"1"}})
		if e != nil || !strings.HasPrefix(r.header.Get("Content-Type"), "application/json") {
			return false
		}
		v, e := decode(r.body)
		if e != nil || len(v) != 2 {
			return false
		}
		if r.status == 202 {
			return v["result"] == "scheduled" || v["result"] == "coalesced"
		}
		_, valid := coalescedPressureResponse(r)
		seconds, _ := strconv.Atoi(r.header.Get("Retry-After"))
		if r.status != 429 || !valid || attempt == 2 || seconds > 2 || waitHistoryPause(ctx, time.Duration(seconds)*time.Second) != nil {
			return false
		}
	}
	return false
}

// All thirteen workers start on the same barrier. They share only an immutable
// public client/context and selected documents; no suite fields are mutated.
func pinnedPressureBurst(ctx context.Context, a *client, before, raw object) bool {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	start := make(chan struct{})
	results := make(chan int, 13)
	for i := 0; i < 13; i++ {
		go func(refresh bool) {
			select {
			case <-start:
			case <-ctx.Done():
				results <- 0
				return
			}
			if refresh {
				r, e := a.request(ctx, "POST", "/api/v1/refresh", "", http.Header{"X-Arxwall-Request": {"1"}})
				joined, ok := coalescedPressureResponse(r)
				if e != nil || !ok {
					results <- 0
				} else if joined {
					results <- 2
				} else {
					results <- 1
				}
				return
			}
			selected, e := api(a, ctx, historyPath("lo0", generation(before)), 200)
			if e != nil || !reflect.DeepEqual(before["history"], selected["history"]) || !sameFaultSection(before["counters"], selected["counters"]) || !sameFaultSection(before["interfaces"], selected["interfaces"]) {
				results <- 0
				return
			}
			counters, e := api(a, ctx, "/api/v1/observations/current/counters?"+url.Values{"generation": {generation(before)}, "limit": {"500"}}.Encode(), 200)
			if e != nil || !sameFaultCounterPage(raw, counters) {
				results <- 0
				return
			}
			results <- 1
		}(i >= 10)
	}
	close(start)
	joined := 0
	valid := true
	for i := 0; i < 13; i++ {
		n := <-results
		if n == 0 {
			valid = false
		}
		if n == 2 {
			joined++
		}
	}
	return valid && joined > 0
}
func exactCounterFailureGap(before, after object, status string) bool {
	old, oe := history(before, "lo0", generation(before))
	ps, pe := history(after, "lo0", generation(after))
	if oe != nil || pe != nil || len(ps) != len(old)+1 || generation(after) != nextHistoryGeneration(generation(before)) || !reflect.DeepEqual(old, ps[:len(old)]) || !failedHistoryPoint(after, status) {
		return false
	}
	a, b := old[len(old)-1], ps[len(ps)-1]
	return a["counter_status"] == "ready" && bytesPair(a["totals"]) && sameClues(a["identity"], b["identity"]) && timeValue(b["counter_started"]).After(timeValue(a["counter_completed"]))
}
func pressureActive(v object, id string, beforeCount, currentCount int) bool {
	return summary(v) && generation(v) == id && obj(v["observation"])["collecting"] == true && obj(v["observation"])["stopped"] == false && beforeCount >= 0 && currentCount == beforeCount+1 && currentCount <= 4096
}

// A refill lasts one collection period but does not synchronize with its
// phase. Observe one passive publication before scheduling the fresh bracket,
// so a tick is not already due when the timeout attempt publishes.
func pressureTick(ctx context.Context, a *client, prior string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var anchor string
	for {
		v, err := api(a, ctx, "/api/v1/observations/current", 200)
		if err != nil || !summary(v) || obj(v["observation"])["stopped"] != false {
			return "", errContract
		}
		id := generation(v)
		if anchor == "" {
			if !validGeneration(prior) || strings.Split(id, ".")[0] != strings.Split(prior, ".")[0] || sequence(id) < sequence(prior) {
				return "", errContract
			}
			anchor = id
		} else if id != anchor {
			if id != nextHistoryGeneration(anchor) || obj(v["observation"])["collecting"] != false {
				return "", errContract
			}
			return id, nil
		}
		if waitHistoryPause(ctx, 100*time.Millisecond) != nil {
			return "", errContract
		}
	}
}

func (s *suite) faultPressure(a, b *client, dir string, core *service, before object) (object, error) {
	stage := "history-concurrent-pinned-reads-refresh-single-active-native-collection"
	// Earlier fault cases consume the public six-token, 0.6-token/second
	// refresh allowance. This fixed functional phase starts after a full refill
	// and a fresh independent native bracket, not an aged earlier view pin.
	// Nothing is retried or re-anchored once the active burst starts.
	s.stage = stage + "/setup-refill"
	if waitHistoryPause(s.ctx, 10*time.Second) != nil {
		return nil, errContract
	}
	s.stage = stage + "/passive-publication"
	tick, e := pressureTick(s.ctx, a, generation(before))
	if e != nil {
		return nil, e
	}
	s.stage = stage + "/fresh-native-source"
	before, e = s.faultNative(a, tick)
	if e != nil {
		return nil, e
	}
	// Read only the selected source before observing idle and holding the owned
	// Core. No API calls occur while it is stopped across the fixed mode change.
	s.stage = stage + "/pinned-raw-source"
	raw, e := s.faultCounterPage(a, generation(before))
	if e != nil {
		return nil, e
	}
	s.stage = stage + "/idle-source"
	idle, e := api(a, s.ctx, "/api/v1/observations/current", 200)
	if e != nil || !summary(idle) || generation(idle) != generation(before) || obj(idle["observation"])["collecting"] != false {
		return nil, errContract
	}
	s.stage = stage + "/fixture-transition"
	resume, e := s.pauseOwnedHistoryCore(core, 0)
	if e != nil {
		return nil, e
	}
	defer resume()
	count, ok := nativeCounterAttempts()
	if !ok || count >= 4096 || !historyFaultMode("timeout-tree") || !resume() {
		return nil, errContract
	}
	s.stage = stage + "/trigger-admission"
	r, e := a.request(s.ctx, "POST", "/api/v1/refresh", "", http.Header{"X-Arxwall-Request": {"1"}})
	v, de := decode(r.body)
	if e != nil || de != nil || r.status != 202 || len(v) != 2 || (v["result"] != "scheduled" && v["result"] != "coalesced") {
		return nil, errContract
	}
	s.stage = stage + "/active-native-start"
	until := time.Now().Add(2 * time.Second)
	observed := false
	for time.Now().Before(until) {
		current, e := api(a, s.ctx, "/api/v1/observations/current", 200)
		n, ok := nativeCounterAttempts()
		if e != nil || !ok {
			return nil, errContract
		}
		if pressureActive(current, generation(before), count, n) {
			observed = true
			break
		}
		if generation(current) != generation(before) || n > count+1 || waitHistoryPause(s.ctx, 10*time.Millisecond) != nil {
			return nil, errContract
		}
	}
	if !observed {
		return nil, errContract
	}
	s.stage = stage + "/witness-counter-tree"
	data, ok := s.counterProcesses()
	tree, found := counterTree(data, core.cmd.Process.Pid)
	if !ok || !found {
		return nil, errContract
	}
	witnessed := time.Now()
	s.stage = stage + "/barrier-burst"
	if !pinnedPressureBurst(s.ctx, a, before, raw) {
		return nil, errContract
	}
	s.stage = stage + "/active-single-start-after-burst"
	current, e := api(a, s.ctx, "/api/v1/observations/current", 200)
	n, ok := nativeCounterAttempts()
	if e != nil || !ok || !pressureActive(current, generation(before), count, n) {
		return nil, errContract
	}
	s.stage = stage
	s.pass(s.stage)
	stage = "history-concurrent-timeout-gap-cleanup-and-native-recovery"
	s.stage = stage + "/wait-exact-first-failure"
	until = time.Now().Add(6 * time.Second)
	var selected object
	for time.Now().Before(until) {
		current, e = api(a, s.ctx, "/api/v1/observations/current", 200)
		if e != nil || !summary(current) {
			return nil, errContract
		}
		if generation(current) != generation(before) {
			s.stage = stage + "/first-failure-generation"
			if generation(current) != nextHistoryGeneration(generation(before)) {
				return nil, errContract
			}
			s.stage = stage + "/first-failure-idle"
			if obj(current["observation"])["collecting"] != false {
				return nil, errContract
			}
			selected = current
			break
		}
		if waitHistoryPause(s.ctx, 20*time.Millisecond) != nil {
			return nil, errContract
		}
	}
	if selected == nil {
		return nil, errContract
	}
	s.stage = stage + "/selected-timeout-source"
	failed, e := s.faultSelectedGeneration(a, selected, "stale", "timeout")
	if e != nil {
		return nil, e
	}
	s.stage = stage + "/exact-single-native-attempt"
	n, ok = nativeCounterAttempts()
	if !ok || n != count+1 {
		return nil, errContract
	}
	s.stage = stage + "/exact-timeout-gap-and-prefix"
	if !exactCounterFailureGap(before, failed, "timeout") {
		return nil, errContract
	}
	s.stage = stage + "/retained-timeout-source"
	failedRaw, e := s.faultCounterPage(a, generation(failed))
	elapsed := timeValue(obj(failed["counters"])["attempt_completed"]).Sub(timeValue(obj(failed["counters"])["attempt_started"]))
	if e != nil || !retainedCounterFailure(failedRaw, raw) {
		return nil, errContract
	}
	s.stage = stage + "/timeout-command-bound"
	if elapsed < 2*time.Second || elapsed > 6*time.Second {
		return nil, errContract
	}
	s.stage = stage + "/owned-child-cleanup"
	if !s.faultChildCleanup(a, core, generation(failed)) {
		return nil, errContract
	}
	s.stage = stage + "/counter-tree-cleanup"
	data, ok = s.counterProcesses()
	if !ok || !counterTreeGone(data, core.cmd.Process.Pid, tree) || time.Since(witnessed) > 15*time.Second {
		return nil, errContract
	}
	s.stage = stage + "/native-recovery"
	recovered, e := s.counterRecovery(a, core, "timeout")
	if e != nil {
		return nil, e
	}
	s.stage = stage + "/continuous-native-source"
	continuous, e := s.faultNative(a, generation(recovered))
	if e != nil {
		return nil, e
	}
	s.stage = stage + "/continuous-arithmetic-and-source-pages"
	ps, pe := history(continuous, "lo0", generation(continuous))
	if pe != nil || !continuousPair(ps[len(ps)-2], ps[len(ps)-1]) || !s.rawCounterOracle(a, ps, "lo0") {
		return nil, errContract
	}
	for _, pinned := range []object{before, failed, recovered, continuous} {
		s.stage = stage + "/pinned-public-views"
		if !s.faultCompare(a, b, dir, pinned) {
			return nil, errContract
		}
	}
	s.stage = stage
	s.pass(s.stage)
	return continuous, nil
}
