// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"time"
)

const historyJail = "/arxwall-history-jail"

type HistoryFaultConfig struct {
	Core, Control, Console string
	Disposable             bool
}

func historyFaultMode(mode string) bool {
	if mode != "native" && mode != "timeout" && mode != "timeout-tree" && mode != "partial" && mode != "stdout-limit" && mode != "stderr-limit" && mode != "nonzero" {
		return false
	}
	return os.WriteFile(historyJail+"/fixture-mode", []byte(mode+"\n"), 0644) == nil
}
func restoreHistoryCounters() bool {
	return os.Chmod(historyJail+"/usr/bin/netstat", 0555) == nil && historyFaultMode("native")
}
func failedHistoryPoint(v object, status string) bool {
	points, e := history(v, "lo0", generation(v))
	if e != nil {
		return false
	}
	p := points[len(points)-1]
	return p["generation"] == generation(v) && p["counter_status"] == status && p["interface_status"] == "ready" && p["continuity"] == "counter-unavailable" && p["totals"] == nil && p["delta"] == nil && identity(p["identity"]) &&
		p["counter_status"] == obj(v["counters"])["latest_status"] && p["interface_started"] == obj(v["interfaces"])["attempt_started"] && p["interface_completed"] == obj(v["interfaces"])["attempt_completed"] && p["counter_started"] == obj(v["counters"])["attempt_started"] && p["counter_completed"] == obj(v["counters"])["attempt_completed"]
}
func retainedCounterFailure(failed, ready object) bool {
	f, r := obj(failed["section"]), obj(ready["section"])
	return section(f) && section(r) && f["facts_started"] != nil && f["facts_completed"] != nil && timeValue(f["attempt_started"]).After(timeValue(r["facts_completed"])) && f["state"] == "stale" && f["latest_status"] != "ready" && f["attempt_started"] != r["attempt_started"] &&
		f["facts_started"] == r["facts_started"] && f["facts_completed"] == r["facts_completed"] && f["count"] == r["count"] && sameRetainedCounterRows(failed, ready)
}
func sameRetainedCounterRows(a, b object) bool {
	left, ln, le := page(a, "counters", generation(a))
	right, rn, re := page(b, "counters", generation(b))
	return le == nil && re == nil && ln == "" && rn == "" && len(left) > 0 && reflect.DeepEqual(left, right)
}
func historyCounterSource(v, raw object) bool {
	points, e := history(v, text(obj(v["history"])["interface"]), generation(v))
	if e != nil {
		return false
	}
	rows, next, e := page(raw, "counters", generation(v))
	if e != nil || next != "" || !sameFaultSection(v["counters"], raw["section"]) {
		return false
	}
	p := points[len(points)-1]
	sec := obj(raw["section"])
	if p["generation"] != generation(v) || p["counter_status"] != "ready" || sec["latest_status"] != "ready" || p["counter_started"] != sec["attempt_started"] || p["counter_completed"] != sec["attempt_completed"] {
		return false
	}
	found := false
	for _, row := range rows {
		if row["name"] == obj(v["history"])["interface"] {
			if found || !bytesPair(p["totals"]) || !reflect.DeepEqual(obj(p["totals"]), object{"received_bytes": row["received_bytes"], "sent_bytes": row["sent_bytes"]}) || !counterIdentityAvailability(p, row["mtu"]) {
				return false
			}
			found = true
		}
	}
	return found || !found && missingNativeHistoryPoint(p)
}
func (s *suite) faultCounterPage(a *client, id string) (object, error) {
	v, e := api(a, s.ctx, "/api/v1/observations/current/counters?"+url.Values{"generation": {id}, "limit": {"500"}}.Encode(), 200)
	if e != nil {
		return nil, errContract
	}
	_, next, e := page(v, "counters", id)
	if e != nil || next != "" {
		return nil, errContract
	}
	return v, nil
}

// State is a read-time freshness projection. Selected facts/attempts remain
// immutable even when a pinned ready section ages to stale.
func sameFaultSection(a, b any) bool {
	if !section(a) || !section(b) {
		return false
	}
	for _, sec := range []object{obj(a), obj(b)} {
		if sec["latest_status"] != "ready" && sec["state"] == "ready" {
			return false
		}
	}
	for _, key := range []string{"latest_status", "attempt_started", "attempt_completed", "facts_started", "facts_completed", "count"} {
		if !reflect.DeepEqual(obj(a)[key], obj(b)[key]) {
			return false
		}
	}
	return true
}
func sameFaultCounterPage(a, b object) bool {
	return sameFaultInventoryPage(a, b, "counters")
}
func sameFaultInventoryPage(a, b object, resource string) bool {
	if _, _, e := page(a, resource, generation(a)); e != nil {
		return false
	}
	if _, _, e := page(b, resource, generation(a)); e != nil {
		return false
	}
	if !sameFaultSection(a["section"], b["section"]) || !reflect.DeepEqual(a["page"], b["page"]) {
		return false
	}
	for _, key := range []string{"started", "completed", "routing_table", "stopped"} {
		if !reflect.DeepEqual(obj(a["observation"])[key], obj(b["observation"])[key]) {
			return false
		}
	}
	return true
}
func (s *suite) faultCompare(a, b *client, dir string, v object) (ok bool) {
	stage := s.stage
	defer func() {
		if ok {
			s.stage = stage
		}
	}()
	id := generation(v)
	name := text(obj(v["history"])["interface"])
	if _, e := history(v, name, id); e != nil {
		return false
	}
	s.stage = stage + "/pinned-history"
	pinned, e := api(a, s.ctx, historyPath(name, id), 200)
	if e != nil || !reflect.DeepEqual(v["history"], pinned["history"]) {
		return false
	}
	s.stage = stage + "/history-cli"
	cli, e := s.cli(dir, strings.TrimPrefix(a.base, "http://"), true, "--interface", name, "--generation", id, "history")
	if e != nil || !reflect.DeepEqual(v["history"], cli["history"]) || !sameFaultSection(v["counters"], cli["counters"]) || !sameFaultSection(v["interfaces"], cli["interfaces"]) {
		return false
	}
	s.stage = stage + "/interface-api"
	interfaces, e := api(a, s.ctx, "/api/v1/observations/current/interfaces?"+url.Values{"generation": {id}, "limit": {"500"}}.Encode(), 200)
	if e != nil || !sameFaultSection(interfaces["section"], v["interfaces"]) {
		return false
	}
	rows, next, e := page(interfaces, "interfaces", id)
	points, pe := history(v, name, id)
	if e != nil || pe != nil || next != "" {
		return false
	}
	s.stage = stage + "/interface-identity"
	if !interfaceHistoryIdentity(v, points[len(points)-1], rows) {
		return false
	}
	s.stage = stage + "/interface-cli"
	interfaceCLI, e := s.cli(dir, strings.TrimPrefix(a.base, "http://"), true, "--generation", id, "--limit", "500", "interfaces")
	if e != nil || !sameFaultInventoryPage(interfaces, interfaceCLI, "interfaces") {
		return false
	}
	s.stage = stage + "/counter-api-cli"
	raw, e := s.faultCounterPage(a, id)
	rawCLI, ce := s.cli(dir, strings.TrimPrefix(a.base, "http://"), true, "--generation", id, "--limit", "500", "counters")
	if e != nil || ce != nil || !sameFaultCounterPage(raw, rawCLI) {
		return false
	}
	s.stage = stage + "/full-history-html"
	full, e := b.get(s.ctx, historyBrowserPath(name, id))
	if e != nil || full.status != 200 || !historyHTML(full.body, v) {
		return false
	}
	s.stage = stage + "/fragment-history-html"
	part, e := b.fragment(s.ctx, historyBrowserPath(name, id))
	return e == nil && part.status == 200 && workspaceFragment(part) && historyHTML(part.body, v)
}
func (s *suite) faultGeneration(a *client, old, state, status string) (v object, err error) {
	stage := s.stage
	s.stage = stage + "/refresh-generation"
	summary, e := s.nextObservation(a, old)
	if e != nil {
		return nil, errContract
	}
	s.stage = stage
	return s.faultSelectedGeneration(a, summary, state, status)
}
func (s *suite) faultSelectedGeneration(a *client, selected object, state, status string) (v object, err error) {
	stage := s.stage
	defer func() {
		if err == nil {
			s.stage = stage
		}
	}()
	if !validGeneration(generation(selected)) || !summary(selected) {
		return nil, errContract
	}
	s.stage = stage + "/counter-state"
	if obj(selected["counters"])["state"] != state {
		return nil, errContract
	}
	s.stage = stage + "/counter-status"
	if obj(selected["counters"])["latest_status"] != status {
		return nil, errContract
	}
	s.stage = stage + "/interface-state"
	if obj(selected["interfaces"])["state"] != "ready" {
		return nil, errContract
	}
	s.stage = stage + "/history-api"
	v, e := api(a, s.ctx, historyPath("lo0", generation(selected)), 200)
	if e != nil {
		return nil, errContract
	}
	s.stage = stage + "/generation-sections"
	if !sameFaultSection(v["counters"], selected["counters"]) || !sameFaultSection(v["interfaces"], selected["interfaces"]) {
		return nil, errContract
	}
	s.stage = stage + "/history-envelope"
	if _, e = history(v, "lo0", generation(selected)); e != nil {
		return nil, e
	}
	return v, nil
}

// This callback runs after the lower kernel read. Drain any collection already
// in flight, then anchor a new refresh to that completed generation. Merely
// comparing to an older caller ID can select counters collected before the lower
// bracket. Exact transition/startup callbacks intentionally do not use this path.
func (s *suite) nextNativeObservation(a *client, old string) (object, error) {
	until := time.Now().Add(90 * time.Second)
	for time.Now().Before(until) {
		v, e := api(a, s.ctx, "/api/v1/observations/current", 200)
		if e != nil || !summary(v) || old != "" && (!validGeneration(old) || strings.Split(generation(v), ".")[0] != strings.Split(old, ".")[0] || sequence(generation(v)) < sequence(old)) {
			return nil, errContract
		}
		if obj(v["observation"])["collecting"] == false {
			return s.nextObservation(a, generation(v))
		}
		if waitHistoryPause(s.ctx, 250*time.Millisecond) != nil {
			return nil, errContract
		}
	}
	return nil, errContract
}
func (s *suite) faultNative(a *client, old string) (object, error) {
	return s.faultNativeResume(a, old, nil)
}
func (s *suite) faultNativeResume(a *client, old string, transition func() bool) (object, error) {
	return s.faultNativeCollection(a, func() (object, error) {
		var v object
		var e error
		if transition == nil {
			selected, err := s.nextNativeObservation(a, old)
			if err != nil {
				return nil, err
			}
			v, e = s.faultSelectedGeneration(a, selected, "ready", "ready")
		} else {
			// A periodic tick and explicit refresh can both run after the fixed
			// transition. Select the first publication, not whichever is latest.
			if !transition() {
				return nil, errContract
			}
			_, e = s.nextObservation(a, old)
			if e == nil {
				id := nextHistoryGeneration(old)
				var selected object
				selected, e = api(a, s.ctx, "/api/v1/observations/current?"+url.Values{"generation": {id}}.Encode(), 200)
				if e == nil {
					v, e = s.faultSelectedGeneration(a, selected, "ready", "ready")
				}
			}
		}

		return v, e
	})
}
func (s *suite) faultNativeCollection(a *client, advance func() (object, error)) (result object, err error) {
	stage := s.stage
	defer func() {
		if err == nil {
			s.stage = stage
		}
	}()
	read := func() ([]kernelCounter, time.Time, time.Time, error) {
		start := time.Now().UTC()
		data, ok := commandAs(s.ctx, pfUser, "/home/arxwall-conformance/counter-oracle")
		end := time.Now().UTC()
		rows, valid := counterOracle(data)
		if !ok || !valid {
			return nil, start, end, errContract
		}
		return rows, start, end, nil
	}
	s.stage = stage + "/lower-native-counter-read"
	before, _, begin, e := read()
	if e != nil {
		return nil, e
	}

	s.stage = stage + "/native-publication"
	v, e := advance()
	if e != nil {
		return nil, e
	}
	s.stage = stage + "/selected-counter-page"
	raw, e := s.faultCounterPage(a, generation(v))
	if e != nil {
		return nil, e
	}
	s.stage = stage + "/upper-native-counter-read"
	after, end, _, e := read()
	rows, _, pe := page(raw, "counters", generation(v))
	if e != nil || pe != nil {
		return nil, errContract
	}
	s.stage = stage + "/native-counter-interval"
	if !counterInterval(obj(raw["section"]), begin, end) {
		return nil, errContract
	}
	s.stage = stage + "/native-counter-set-and-values"
	if !counterBracket(before, after, rows) {
		return nil, errContract
	}
	s.stage = stage + "/history-counter-source"
	if !historyCounterSource(v, raw) {
		return nil, errContract
	}
	s.stage = strings.TrimSuffix(s.stage, "/history-counter-source")
	return v, nil
}

// Only the fixed private jail and disposable MTU/recreation fixtures need root. Core, CLI, Console and
// independent kernel counter reads use UID/GID 32767 with no supplementary groups.
func RunHistoryFaults(ctx context.Context, c HistoryFaultConfig) (report Report, err error) {
	if !c.Disposable || runtime.GOOS != "openbsd" || runtime.GOARCH != "amd64" || os.Getuid() != 0 || os.Geteuid() != 0 || !executable(c.Core) || !executable(c.Control) || !executable(c.Console) {
		return report, errors.New("explicit root disposable history candidates required")
	}
	ctx, cancel := context.WithTimeout(ctx, 9*time.Minute)
	defer cancel()
	s := &suite{ctx: ctx, user: pfUser, config: Config{Core: c.Core, Control: c.Control, Console: c.Console}, stage: "history-fault-bootstrap", report: Report{Version: 1, Kind: "independent-history-failure-timing-identity-recreation-flags-command-failures-pressure-and-clock-composition-not-full-m1-acceptance", Profile: "openbsd-7.9-amd64"}}
	dir := historyJail + "/state"
	if _, ok := commandAs(ctx, pfUser, c.Core, "init", "--state-dir", dir); !ok {
		return report, s.fail()
	}
	defer os.Remove(filepath.Join(dir, "management.token"))
	secret, e := token(dir, "management.token")
	if e != nil {
		return report, s.fail()
	}
	seam := historyJail + "/usr/bin/netstat"
	defer func() {
		if os.Chmod(seam, 0555) != nil || !historyFaultMode("native") {
			report = Report{}
			err = errors.New("history fixture restoration failed")
		}
	}()
	if os.Chmod(seam, 0) != nil {
		return report, s.fail()
	}
	core, e := startInJail(ctx, pfUser, historyJail, "/core", "Development API listening on ", "serve", "--development", "--state-dir", "/state", "--listen", "127.0.0.1:0")
	if e != nil {
		return report, s.fail()
	}
	defer func() {
		if core != nil && core.stop() != nil {
			report = Report{}
			err = errors.New("history Core cleanup failed")
		}
	}()
	a := newClient(core.endpoint, secret, false)
	consoleDir, e := os.MkdirTemp("/tmp", "arxwall-history-console-")
	if e != nil {
		return report, s.fail()
	}
	defer os.RemoveAll(consoleDir)
	if os.Chown(consoleDir, 32767, 32767) != nil {
		return report, s.fail()
	}
	if _, ok := commandAs(ctx, pfUser, c.Console, "init", "--state-dir", consoleDir); !ok {
		return report, s.fail()
	}
	consoleToken, e := token(consoleDir, "console.token")
	if e != nil || consoleToken == secret {
		return report, s.fail()
	}
	console, e := startAs(ctx, pfUser, c.Console, "Development Console listening on ", "serve", "--development", "--state-dir", consoleDir, "--core-state-dir", dir, "--core-endpoint", core.endpoint, "--listen", "127.0.0.1:0")
	if e != nil {
		return report, s.fail()
	}
	defer func() {
		if console != nil && console.stop() != nil {
			report = Report{}
			err = errors.New("history Console cleanup failed")
		}
	}()
	b := newClient(console.endpoint, "", true)
	a.secrets = []string{secret, consoleToken}
	b.secrets = []string{secret, consoleToken}
	if _, e = s.login(b, consoleToken); e != nil {
		return report, s.fail()
	}
	s.stage = "history-initial-denial-missing-not-zero"
	missing, e := s.faultGeneration(a, "", "missing", "permission-denied")
	if e != nil {
		return report, s.fail()
	}
	s.stage += "/null-point"
	if !failedHistoryPoint(missing, "permission-denied") {
		return report, s.fail()
	}
	s.stage = strings.TrimSuffix(s.stage, "/null-point")
	if !s.faultCompare(a, b, dir, missing) {
		return report, s.fail()
	}
	raw, e := s.faultCounterPage(a, generation(missing))
	if e != nil {
		return report, s.fail()
	}
	rows, _, e := page(raw, "counters", generation(missing))
	if e != nil || len(rows) != 0 || obj(raw["section"])["facts_started"] != nil || obj(raw["section"])["facts_completed"] != nil || obj(raw["section"])["count"] != nil {
		return report, s.fail()
	}
	absent, e := api(a, ctx, historyPath("arxwall-never-observed", generation(missing)), 404)
	if e != nil || !apiFailure(absent, "interface_not_observed") {
		return report, s.fail()
	}
	s.pass(s.stage)
	s.stage = "history-native-baseline-and-continuous-kernel-brackets"
	ready, e := s.counterRecovery(a, core, "permission-denied")
	if e != nil {
		return report, s.fail()
	}
	points, _ := history(ready, "lo0", generation(ready))
	last := points[len(points)-1]
	if last["continuity"] != "baseline" || last["delta"] != nil || !s.faultCompare(a, b, dir, ready) {
		return report, s.fail()
	}
	continuous, e := s.faultNative(a, generation(ready))
	if e != nil {
		return report, s.fail()
	}
	points, _ = history(continuous, "lo0", generation(continuous))
	if !continuousPair(points[len(points)-2], points[len(points)-1]) || !s.rawCounterOracle(a, points, "lo0") || !s.faultCompare(a, b, dir, continuous) {
		return report, s.fail()
	}
	readyRaw, e := s.faultCounterPage(a, generation(continuous))
	if e != nil {
		return report, s.fail()
	}
	s.pass(s.stage)
	previous := continuous
	for _, tc := range []struct{ mode, status string }{{"timeout", "timeout"}, {"partial", "malformed-output"}, {"denied", "permission-denied"}, {"stdout-limit", "limit-exceeded"}, {"stderr-limit", "limit-exceeded"}, {"nonzero", "native-error"}} {
		s.stage = "history-" + tc.mode + "-gap-retained-facts-and-pinned-views"
		if tc.mode == "denied" {
			if os.Chmod(seam, 0) != nil {
				return report, s.fail()
			}
		} else if os.Chmod(seam, 0555) != nil || !historyFaultMode(tc.mode) {
			return report, s.fail()
		}
		stage := s.stage
		failed, e := s.faultGeneration(a, generation(previous), "stale", tc.status)
		if e != nil {
			return report, s.fail()
		}
		s.stage = stage + "/null-gap"
		if !failedHistoryPoint(failed, tc.status) {
			return report, s.fail()
		}
		s.stage = stage + "/retained-source"
		raw, e := s.faultCounterPage(a, generation(failed))
		if e != nil || !retainedCounterFailure(raw, readyRaw) {
			return report, s.fail()
		}
		s.stage = stage
		if !s.faultCompare(a, b, dir, failed) || !s.faultCompare(a, b, dir, continuous) {
			return report, s.fail()
		}
		if tc.mode == "timeout" {
			s.stage = stage + "/deadline"
			sec := obj(raw["section"])
			d := timeValue(sec["attempt_completed"]).Sub(timeValue(sec["attempt_started"]))
			if d < 2*time.Second || d > 6*time.Second {
				return report, s.fail()
			}
		}
		if tc.mode == "stdout-limit" || tc.mode == "stderr-limit" || tc.mode == "nonzero" {
			if !boundedCounterCommandFailure(failed, tc.status) || !s.faultChildCleanup(a, core, generation(failed)) {
				return report, s.fail()
			}
		}
		previous = failed
		s.stage = stage
		s.pass(s.stage)
	}
	s.stage = "history-native-recovery-baseline-then-continuous-without-gap-bridge"
	recovered, e := s.counterRecovery(a, core, "native-error")
	if e != nil {
		return report, s.fail()
	}
	points, _ = history(recovered, "lo0", generation(recovered))
	last = points[len(points)-1]
	if last["continuity"] != "baseline" || last["delta"] != nil || !s.faultCompare(a, b, dir, recovered) || !s.faultCompare(a, b, dir, previous) {
		return report, s.fail()
	}
	resumed, e := s.faultNative(a, generation(recovered))
	if e != nil {
		return report, s.fail()
	}
	points, _ = history(resumed, "lo0", generation(resumed))
	if !continuousPair(points[len(points)-2], points[len(points)-1]) || !s.rawCounterOracle(a, points, "lo0") || !s.faultCompare(a, b, dir, resumed) || !s.faultCompare(a, b, dir, recovered) {
		return report, s.fail()
	}
	s.pass(s.stage)
	// Finish the original retained-source fault series before introducing the
	// pressure burst and its four pinned public-view comparisons. The pressure
	// phase owns its source anchor and exact timeout/recovery assertions.
	resumed, e = s.faultPressure(a, b, dir, core, resumed)
	if e != nil {
		return report, s.fail()
	}
	if !s.faultTiming(a, b, dir, core, resumed) {
		return report, s.fail()
	}
	if !s.faultIdentity(a, b, dir, core) {
		return report, s.fail()
	}
	if !s.faultMTU(a, b, dir, core) {
		return report, s.fail()
	}
	if !s.faultFlags(a, b, dir, core) {
		return report, s.fail()
	}
	if !s.faultClock(a, b, dir, core) || !s.sustainedCounters(a, core) {
		return report, s.fail()
	}
	s.stage = "history-owned-product-and-listener-shutdown"
	if console.stop() != nil {
		return report, s.fail()
	}
	console = nil
	if core.stop() != nil {
		return report, s.fail()
	}
	core = nil
	if !s.faultInitialIdentity(c, generation(resumed)) {
		return report, s.fail()
	}
	s.stage = "history-owned-product-and-listener-shutdown"
	s.pass(s.stage)
	return s.report, nil
}
