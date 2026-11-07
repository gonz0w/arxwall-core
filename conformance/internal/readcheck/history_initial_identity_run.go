// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"net/url"
	"os"
	"reflect"
	"strings"
)

func missingIdentitySection(v any) bool {
	sec := obj(v)
	return section(v) && sec["state"] == "missing" && sec["latest_status"] == "permission-denied" && sec["facts_started"] == nil && sec["facts_completed"] == nil && sec["count"] == nil
}
func initialIdentityHistory(v object) bool {
	points, e := history(v, "lo0", generation(v))
	if e != nil || !missingIdentitySection(v["interfaces"]) || points[len(points)-1]["generation"] != generation(v) || sequence(text(points[0]["generation"])) != 1 {
		return false
	}
	for i, p := range points {
		if !identityUnavailablePoint(p) || i > 0 && p["generation"] != nextHistoryGeneration(text(points[i-1]["generation"])) {
			return false
		}
	}
	return true
}
func initialIdentityInventory(v object) bool {
	rows, next, e := page(v, "interfaces", generation(v))
	return e == nil && next == "" && len(rows) == 0 && obj(v["page"])["total"] == nil && missingIdentitySection(v["section"])
}
func initialIdentitySource(v, inventory, raw object) bool {
	if !initialIdentityHistory(v) || !initialIdentityInventory(inventory) || generation(v) != generation(inventory) || !sameFaultSection(v["interfaces"], inventory["section"]) || !historyCounterSource(v, raw) {
		return false
	}
	points, _ := history(v, "lo0", generation(v))
	p, sec := points[len(points)-1], obj(inventory["section"])
	return p["interface_started"] == sec["attempt_started"] && p["interface_completed"] == sec["attempt_completed"]
}
func initialIdentityPrefix(v, selected object) bool {
	if !initialIdentityHistory(v) || !initialIdentityHistory(selected) {
		return false
	}
	all, _ := history(v, "lo0", generation(v))
	points, _ := history(selected, "lo0", generation(selected))
	return len(points) <= len(all) && reflect.DeepEqual(points, all[:len(points)])
}
func (s *suite) initialIdentityViews(a, b *client, dir string, v object) bool {
	if !initialIdentityHistory(v) {
		return false
	}
	points, _ := history(v, "lo0", generation(v))
	for _, p := range points {
		id := text(p["generation"])
		selected, e := api(a, s.ctx, historyPath("lo0", id), 200)
		inventory, ie := s.identityInterfacePage(a, id)
		raw, re := s.faultCounterPage(a, id)
		if e != nil || ie != nil || re != nil || !initialIdentityPrefix(v, selected) || !initialIdentitySource(selected, inventory, raw) || !s.faultCompare(a, b, dir, selected) {
			return false
		}
	}
	return true
}
func (s *suite) initialIdentityPublication(a *client) (result object, err error) {
	stage := s.stage
	defer func() {
		if err == nil {
			s.stage = stage
		}
	}()
	s.stage = stage + "/await-first-publication"
	selected, e := s.wait(a)
	if e != nil {
		return nil, e
	}
	id := strings.Split(generation(selected), ".")[0] + ".1"
	s.stage = stage + "/select-exact-sequence-one"
	selected, e = api(a, s.ctx, "/api/v1/observations/current?"+url.Values{"generation": {id}}.Encode(), 200)
	if e != nil {
		return nil, e
	}
	s.stage = stage + "/first-summary-and-history"
	return s.identitySelected(a, selected, "missing")
}
func (s *suite) faultInitialIdentity(c HistoryFaultConfig, oldID string) (ok bool) {
	s.stage = "history-initial-identity-denial-first-native-counter-publication"
	stage := s.stage
	s.stage = stage + "/create-state"
	dir := historyJail + "/initial-state"
	if os.Mkdir(dir, 0700) != nil {
		return false
	}
	defer func() {
		if os.RemoveAll(dir) != nil {
			s.stage, ok = "history-initial-identity-state-cleanup", false
		}
	}()
	s.stage = stage + "/state-owner"
	if os.Chown(dir, 32767, 32767) != nil {
		return false
	}
	s.stage = stage + "/initialize-credential"
	if _, valid := commandAs(s.ctx, pfUser, c.Core, "init", "--state-dir", dir); !valid {
		return false
	}
	s.stage = stage + "/read-credential"
	secret, e := token(dir, "management.token")
	if e != nil {
		return false
	}
	seam := historyJail + "/sbin/ifconfig"
	defer func() {
		if os.Chmod(seam, 0555) != nil {
			s.stage, ok = "history-initial-identity-fixture-restoration", false
		}
	}()
	s.stage = stage + "/deny-copied-ifconfig"
	if os.Chmod(seam, 0) != nil {
		return false
	}
	var core, console *service
	defer func() {
		if console != nil && console.stop() != nil {
			s.stage, ok = "history-initial-identity-console-cleanup", false
		}
		if core != nil && core.stop() != nil {
			s.stage, ok = "history-initial-identity-core-cleanup", false
		}
	}()
	a := &client{}
	// Bracket before launching this new Core, so its exact sequence-one counter
	// publication cannot precede the independent lower native read.
	s.stage = stage
	first, e := s.faultNativeCollection(a, func() (object, error) {
		s.stage = stage + "/launch-fresh-core"
		core, e = startInJail(s.ctx, pfUser, historyJail, "/core", "Development API listening on ", "serve", "--development", "--state-dir", "/initial-state", "--listen", "127.0.0.1:0")
		if e != nil {
			return nil, e
		}
		*a = *newClient(core.endpoint, secret, false)
		s.stage = stage
		return s.initialIdentityPublication(a)
	})
	if e != nil {
		return false
	}
	s.stage = stage + "/first-history-and-new-context"
	if !initialIdentityHistory(first) || len(obj(first["history"])["samples"].([]any)) != 1 || strings.Split(generation(first), ".")[0] == strings.Split(oldID, ".")[0] {
		return false
	}
	s.stage = stage + "/console-bootstrap"
	consoleDir, e := os.MkdirTemp("/tmp", "arxwall-history-initial-console-")
	if e != nil {
		return false
	}
	defer os.RemoveAll(consoleDir)
	if os.Chown(consoleDir, 32767, 32767) != nil {
		return false
	}
	if _, valid := commandAs(s.ctx, pfUser, c.Console, "init", "--state-dir", consoleDir); !valid {
		return false
	}
	consoleToken, e := token(consoleDir, "console.token")
	if e != nil || consoleToken == secret {
		return false
	}
	console, e = startAs(s.ctx, pfUser, c.Console, "Development Console listening on ", "serve", "--development", "--state-dir", consoleDir, "--core-state-dir", dir, "--core-endpoint", core.endpoint, "--listen", "127.0.0.1:0")
	if e != nil {
		return false
	}
	b := newClient(console.endpoint, "", true)
	a.secrets, b.secrets = []string{secret, consoleToken}, []string{secret, consoleToken}
	s.stage = stage + "/console-login-and-pinned-first-view"
	if _, e = s.login(b, consoleToken); e != nil || !s.initialIdentityViews(a, b, dir, first) {
		return false
	}
	s.stage = stage + "/old-context-and-unobserved-selector"
	expired, e := api(a, s.ctx, historyPath("lo0", oldID), 410)
	absent, ae := api(a, s.ctx, historyPath("arxwall-never-observed", generation(first)), 404)
	if e != nil || ae != nil || !apiFailure(expired, "generation_expired") || !apiFailure(absent, "interface_not_observed") {
		return false
	}
	s.stage = stage
	s.pass(s.stage)
	s.stage = "history-initial-identity-repeated-denial-no-inherited-inventory"
	repeated, e := s.identityNativeState(a, generation(first), "missing")
	if e != nil || !identityGapAppend(first, repeated) || !s.initialIdentityViews(a, b, dir, repeated) || !s.faultCompare(a, b, dir, first) {
		return false
	}
	s.pass(s.stage)
	s.stage = "history-initial-identity-first-recovery-baseline-and-continuous"
	current, e := api(a, s.ctx, "/api/v1/observations/current", 200)
	if e != nil || !summary(current) || obj(current["observation"])["collecting"] != false {
		return false
	}
	previous, e := api(a, s.ctx, historyPath("lo0", generation(current)), 200)
	if e != nil || !initialIdentityHistory(previous) || !s.initialIdentityViews(a, b, dir, previous) || generation(previous) != generation(repeated) && !identityGapAppend(repeated, previous) {
		return false
	}
	recovered, e := s.faultNativeResume(a, generation(previous), func() bool { return os.Chmod(seam, 0555) == nil })
	if e != nil || !identityRecoveryBaseline(previous, recovered) || !s.faultCompare(a, b, dir, recovered) || !s.faultCompare(a, b, dir, previous) {
		return false
	}
	resumed, e := s.faultNative(a, generation(recovered))
	if e != nil {
		return false
	}
	recovery, _ := history(recovered, "lo0", generation(recovered))
	points, e := history(resumed, "lo0", generation(resumed))
	if e != nil || len(points) <= len(recovery) || !reflect.DeepEqual(recovery, points[:len(recovery)]) {
		return false
	}
	for i := len(recovery); i < len(points); i++ {
		if !continuousPair(points[i-1], points[i]) || !s.rawCounterOracle(a, points[:i+1], "lo0") {
			return false
		}
	}
	if !s.faultCompare(a, b, dir, resumed) || !s.faultCompare(a, b, dir, recovered) || !s.initialIdentityViews(a, b, dir, repeated) {
		return false
	}
	s.pass(s.stage)
	if !s.faultRecreation(a, b, dir, core) {
		return false
	}
	s.stage = "history-owned-product-and-listener-shutdown"
	if console.stop() != nil {
		return false
	}
	console = nil
	if core.stop() != nil {
		return false
	}
	core = nil
	return true
}
