// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"io"
	"os"
	"strconv"
	"syscall"
	"time"
)

const ruleAdmissionProgram = "/home/arxwall-conformance/rule-admission-failure"
const ruleAdmissionKind = "independent-admission-failure-peer-denial-public-worker-rule-composition-not-full-m1-acceptance"

var ruleAdmissionChecks = []string{
	"rules-admission-empty-eof-interlock-and-recovery",
	"rules-admission-wrong-version-interlock-and-recovery",
	"rules-admission-duplicate-key-interlock-and-recovery",
	"rules-admission-trailing-byte-interlock-and-recovery",
	"rules-admission-oversized-request-interlock-and-recovery",
	"rules-admission-one-right-interlock-and-recovery",
	"rules-admission-125-rights-interlock-and-recovery",
	"rules-admission-missing-write-eof-interlock-and-recovery",
	"rules-admission-failure-archives-and-original-images-preserved",
}

type RuleAdmissionEvidence struct {
	Mode       int    `json:"mode"`
	SentBytes  int    `json:"sent_bytes"`
	SentRights int    `json:"sent_rights"`
	Closure    string `json:"closure"`
}

func decodeRuleAdmissionProbe(data []byte) (object, error) {
	if len(data) > 4096 {
		return nil, errContract
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	first, e := d.Token()
	if e != nil || first != json.Delim('{') {
		return nil, errContract
	}
	v := object{}
	for d.More() {
		key, e := d.Token()
		k, ok := key.(string)
		if e != nil || !ok {
			return nil, errContract
		}
		if _, exists := v[k]; exists {
			return nil, errContract
		}
		value, e := d.Token()
		if e != nil {
			return nil, errContract
		}
		switch value.(type) {
		case string, bool, json.Number:
		default:
			return nil, errContract
		}
		v[k] = value
	}
	end, e := d.Token()
	if e != nil || end != json.Delim('}') {
		return nil, errContract
	}
	if _, e = d.Token(); e != io.EOF {
		return nil, errContract
	}
	return v, nil
}
func validRuleAdmissionProbe(data []byte, mode int) bool {
	v, e := decodeRuleAdmissionProbe(data)
	if e != nil || len(data) > 4096 || len(v) != 15 || mode < 1 || mode > 8 || v["version"] != json.Number("1") || v["kind"] != "independent-rule-admission-failure-probe" || v["profile"] != "openbsd-7.9-amd64" || v["mode"] != json.Number(strconv.Itoa(mode)) {
		return false
	}
	bytes := 129
	// Derive fixed byte lengths locally; no acceptance based on a reported length alone.
	requests := []string{"", `{"version":2,"operation":"pf-rules"}`, `{"version":1,"version":1,"operation":"pf-rules"}`, `{"version":1,"operation":"pf-rules"}x`, "", `{"version":1,"operation":"pf-rules"}`, `{"version":1,"operation":"pf-rules"}`, `{"version":1,"operation":"pf-rules"}`}
	if mode != 5 {
		bytes = len(requests[mode-1])
	}
	rights := 0
	if mode == 6 {
		rights = 1
	}
	if mode == 7 {
		rights = 125
	}
	if v["sent_bytes"] != json.Number(strconv.Itoa(bytes)) || v["sent_rights"] != json.Number(strconv.Itoa(rights)) || v["write_eof"] != (mode != 8) || v["received_bytes"] != json.Number("0") || v["received_rights"] != json.Number("0") {
		return false
	}
	for _, k := range []string{"identity_verified", "peer_root_verified", "bounded", "descriptors_restored"} {
		if v[k] != true {
			return false
		}
	}
	if mode == 7 {
		return v["eof"] == true && v["reset"] == false || v["eof"] == false && v["reset"] == true
	}
	return v["eof"] == true && v["reset"] == false
}

func (s *suite) ruleAdmissionFailureCase(mode int, a, b *client, dir string, core *service, listener **ruleListener, prior object, entryHash, workerHash [32]byte) (next object, identity syscall.Stat_t, err error) {
	stage := ruleAdmissionChecks[mode-1]
	s.stage = stage + "/native-predecessor"
	lower, e := s.ruleOracle()
	if e != nil {
		return nil, identity, e
	}
	if _, e = s.ruleStable(a, generation(prior)); e != nil {
		return nil, identity, e
	}
	// Drain healthy dispatch before selecting the final retained facts, and
	// bracket that real collection with native reads taken in temporal order.
	if (*listener).stop() != nil {
		*listener = nil
		return nil, identity, errContract
	}
	*listener = nil
	if !ruleJournal("") || !workerClean(s.ctx) || !admissionNoSurvivors(s.ctx) || !removeOwnedRuleSocket() {
		return nil, identity, errContract
	}
	idle, e := s.ruleIdle(a)
	if e != nil {
		return nil, identity, e
	}
	ready, e := api(a, s.ctx, ruleResource+"?generation="+generation(idle), 200)
	rows, _, pe := rulePage(ready, generation(idle))
	upper, oe := s.ruleOracle()
	if e != nil || pe != nil || oe != nil || !ruleBracket(lower, rows, upper) {
		return nil, identity, errContract
	}
	// Stop only the owned, independently corroborated idle Core. No HTTP during pause.
	resume, e := s.pauseRuleCore(core)
	if e != nil {
		return nil, identity, e
	}
	defer func() {
		if !resume() {
			err = errContract
		}
	}()
	s.stage = stage + "/idle-listener"
	*listener, e = startRuleListener(s.ctx)
	if e != nil {
		return nil, identity, e
	}
	if _, ok := s.rulePeerListener(*listener); !ok || !workerClean(s.ctx) || !admissionNoSurvivors(s.ctx) {
		return nil, identity, errContract
	}
	journal, e := os.Lstat(ruleMark)
	if e != nil || journal.Size() != 0 || journal.Mode().Perm() != 0600 || fileRuleAuthority(journal) != [3]uint32{0, 0, 1} {
		return nil, identity, errContract
	}
	socket, e := os.Lstat(ruleSocket)
	if e != nil || socket.Mode()&os.ModeSocket == 0 || fileRuleAuthority(socket) != [3]uint32{0, 65534, 1} {
		return nil, identity, errContract
	}
	s.stage = stage + "/request-no-fact-eof"
	data, ok := command(s.ctx, ruleAdmissionProgram, strconv.Itoa(mode))
	if !ok || !validRuleAdmissionProbe(data, mode) {
		return nil, identity, errContract
	}
	s.stage = stage + "/listener-reap-and-interlock"
	if !waitFailedRuleListener(s.ctx, listener) || !workerClean(s.ctx) || !admissionNoSurvivors(s.ctx) || !s.ruleCoreState(core, true) || !s.historyNoChildren(core) || !rulePeerSameFile(ruleSocket, socket) {
		return nil, identity, errContract
	}
	marked, e := os.Lstat(ruleMark)
	if e != nil || !os.SameFile(journal, marked) || !ruleJournal("!") {
		return nil, identity, errContract
	}
	st, ok := marked.Sys().(*syscall.Stat_t)
	if !ok || !safeRuleMarker(st) {
		return nil, identity, errContract
	}
	if !resume() || !s.ruleCoreState(core, false) || !s.pfRefresh(a) {
		return nil, identity, errContract
	}
	s.stage = stage + "/public-retained-facts"
	failed, e := s.ruleWait(a, generation(ready), "stale", "native-error")
	if e != nil || obj(failed["os"])["state"] != "ready" {
		return nil, identity, errContract
	}
	page, e := api(a, s.ctx, ruleResource+"?generation="+generation(failed), 200)
	if e != nil || !ruleRetainedFailure(ready, page) || !s.ruleCompare(a, b, dir, page) || !s.rulePages(a, b, dir, page) {
		return nil, identity, errContract
	}
	pinned, e := api(a, s.ctx, ruleResource+"?generation="+generation(ready), 200)
	if e != nil || !rulePinnedWorkerFacts(ready, pinned) || !s.ruleCompare(a, b, dir, pinned) || !s.rulePages(a, b, dir, pinned) {
		return nil, identity, errContract
	}
	s.stage = stage + "/refused-restart"
	if !removeOwnedRuleSocket() || !ruleRestartRefused(s.ctx) || !ruleJournal("!") || !workerClean(s.ctx) || !admissionNoSurvivors(s.ctx) {
		return nil, identity, errContract
	}
	if _, e = s.ruleIdle(a); e != nil {
		return nil, identity, e
	}
	recoverCore, e := s.pauseRuleCore(core)
	if e != nil {
		return nil, identity, e
	}
	defer func() {
		if !recoverCore() {
			err = errContract
		}
	}()
	s.stage = stage + "/explicit-fixture-reconciliation"
	identity, e = archiveRuleFailure(5 + mode)
	if e != nil {
		return nil, identity, e
	}
	for _, pair := range []struct {
		path string
		hash [32]byte
	}{{ruleImage, entryHash}, {workerTarget, workerHash}} {
		blob, e := fixedWorkerFile(pair.path)
		if e != nil || sha256.Sum256(blob) != pair.hash {
			return nil, identity, errContract
		}
	}
	*listener, e = startRuleListener(s.ctx)
	if e != nil || !recoverCore() || !s.ruleCoreState(core, false) {
		return nil, identity, errContract
	}
	s.stage = stage + "/native-recovery"
	if waitHistoryPause(s.ctx, 1800*time.Millisecond) != nil {
		return nil, identity, errContract
	}
	next, e = s.ruleStable(a, generation(page))
	if e != nil || !s.ruleCompare(a, b, dir, next) || !s.rulePages(a, b, dir, next) || !archivedRuleFailure(5+mode, &identity) {
		return nil, identity, errContract
	}
	still, e := api(a, s.ctx, ruleResource+"?generation="+generation(page), 200)
	if e != nil || !rulePinnedWorkerFacts(page, still) || !s.ruleCompare(a, b, dir, still) || !s.rulePages(a, b, dir, still) {
		return nil, identity, errContract
	}
	v, _ := decodeRuleAdmissionProbe(data)
	n, _ := strconv.Atoi(string(v["sent_bytes"].(json.Number)))
	rights, _ := strconv.Atoi(string(v["sent_rights"].(json.Number)))
	closure := "eof"
	if v["reset"] == true {
		closure = "reset"
	}
	s.report.RuleAdmissionFailures = append(s.report.RuleAdmissionFailures, RuleAdmissionEvidence{mode, n, rights, closure})
	s.pass(stage)
	return next, identity, nil
}
func (s *suite) ruleAdmissionFailures(a, b *client, dir string, core *service, listener **ruleListener, prior object) (object, error) {
	s.stage = "rules-admission-fixed-images"
	if _, e := fixedWorkerFile(ruleAdmissionProgram); e != nil {
		return nil, e
	}
	entry, e := fixedWorkerFile(ruleImage)
	if e != nil {
		return nil, e
	}
	worker, e := fixedWorkerFile(workerTarget)
	if e != nil {
		return nil, e
	}
	eh, wh := sha256.Sum256(entry), sha256.Sum256(worker)
	identities := [8]syscall.Stat_t{}
	for mode := 1; mode <= 8; mode++ {
		prior, identities[mode-1], e = s.ruleAdmissionFailureCase(mode, a, b, dir, core, listener, prior, eh, wh)
		if e != nil {
			return nil, e
		}
	}
	s.stage = ruleAdmissionChecks[8]
	for i := range identities {
		if !archivedRuleFailure(6+i, &identities[i]) {
			return nil, errContract
		}
	}
	for _, pair := range []struct {
		path string
		hash [32]byte
	}{{ruleImage, eh}, {workerTarget, wh}} {
		blob, e := fixedWorkerFile(pair.path)
		if e != nil || sha256.Sum256(blob) != pair.hash {
			return nil, errContract
		}
	}
	s.pass(s.stage)
	return prior, nil
}
