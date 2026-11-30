// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os/exec"
	"syscall"
	"time"
)

func waitFailedRuleListener(ctx context.Context, listener **ruleListener) bool {
	if *listener == nil {
		return false
	}
	select {
	case e := <-(*listener).done:
		*listener = nil
		var exit *exec.ExitError
		return errors.As(e, &exit) && exit.ExitCode() == 70
	case <-ctx.Done():
		return false
	case <-time.After(15 * time.Second):
		return false
	}
}

func (s *suite) ruleWorkerFaultCase(mode int, a, b *client, dir string, core *service, listener **ruleListener, prior object, imageHash, originalHash [32]byte) (next object, identity syscall.Stat_t, err error) {
	stage := publicWorkerChecks[mode-1]
	s.stage = stage + "/native-predecessor"
	lower, e := s.ruleOracle()
	if e != nil {
		return nil, identity, errContract
	}
	ready, e := s.ruleStable(a, generation(prior))
	if e != nil || !s.ruleCompare(a, b, dir, ready) {
		return nil, identity, errContract
	}
	// Drain the healthy listener before freezing its last successful native facts.
	if (*listener).stop() != nil {
		*listener = nil
		return nil, identity, errContract
	}
	*listener = nil
	if !ruleJournal("") || !workerClean(s.ctx) || !removeOwnedRuleSocket() {
		return nil, identity, errContract
	}
	idle, e := s.ruleIdle(a)
	if e != nil {
		return nil, identity, errContract
	}
	baseline, e := api(a, s.ctx, ruleResource+"?generation="+generation(idle), 200)
	rows, _, pe := rulePage(baseline, generation(idle))
	upper, oe := s.ruleOracle()
	if e != nil || pe != nil || oe != nil || !ruleBracket(lower, rows, upper) || obj(baseline["section"])["count"] == nil {
		return nil, identity, errContract
	}
	s.stage = stage + "/owned-installation/core-pause"
	resume, e := s.pauseRuleCore(core)
	if e != nil {
		return nil, identity, e
	}
	defer func() {
		if !resume() {
			err = errContract
		}
	}()
	s.stage = stage + "/owned-installation/worker-image"
	if !installWorker(s.ctx, fmt.Sprintf("/home/arxwall-supervision/fixture-%d", mode), imageHash) {
		return nil, identity, errContract
	}
	s.stage = stage + "/owned-installation/listener-start"
	*listener, e = startRuleListener(s.ctx)
	if e != nil {
		return nil, identity, errContract
	}
	s.stage = stage + "/owned-installation/empty-journal"
	if !ruleJournal("") {
		return nil, identity, errContract
	}
	s.stage = stage + "/owned-installation/core-resume"
	if !resume() {
		return nil, identity, errContract
	}
	s.stage = stage + "/owned-installation/core-running"
	if !s.ruleCoreState(core, false) {
		return nil, identity, errContract
	}
	s.stage = stage + "/owned-installation/refresh"
	if !s.pfRefresh(a) {
		return nil, identity, errContract
	}
	s.stage = stage + "/public-failure"
	failed, e := s.ruleWait(a, generation(baseline), "stale", "native-error")
	if e != nil || obj(failed["os"])["state"] != "ready" || !waitFailedRuleListener(s.ctx, listener) || !workerClean(s.ctx) || !ruleJournal("!") {
		return nil, identity, errContract
	}
	page, e := api(a, s.ctx, ruleResource+"?generation="+generation(failed), 200)
	if e != nil || !ruleRetainedFailure(baseline, page) || !s.ruleCompare(a, b, dir, page) || !s.rulePages(a, b, dir, page) {
		return nil, identity, errContract
	}
	pinned, e := api(a, s.ctx, ruleResource+"?generation="+generation(baseline), 200)
	if e != nil || !rulePinnedWorkerFacts(baseline, pinned) || !s.ruleCompare(a, b, dir, pinned) {
		return nil, identity, errContract
	}
	s.stage = stage + "/retained-interlock"
	if !removeOwnedRuleSocket() || !ruleRestartRefused(s.ctx) || !ruleJournal("!") || !workerClean(s.ctx) {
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
	identity, e = archiveRuleFailure(mode)
	if e != nil || !installWorker(s.ctx, workerOriginal, originalHash) {
		return nil, identity, errContract
	}
	*listener, e = startRuleListener(s.ctx)
	if e != nil || !recoverCore() || !s.ruleCoreState(core, false) {
		return nil, identity, errContract
	}
	s.stage = stage + "/native-recovery"
	next, e = s.ruleStable(a, generation(page))
	if e != nil || !s.ruleCompare(a, b, dir, next) || !s.rulePages(a, b, dir, next) || !archivedRuleFailure(mode, &identity) {
		return nil, identity, errContract
	}
	stillFailed, e := api(a, s.ctx, ruleResource+"?generation="+generation(page), 200)
	if e != nil || !rulePinnedWorkerFacts(page, stillFailed) || !s.ruleCompare(a, b, dir, stillFailed) {
		return nil, identity, errContract
	}
	s.pass(stage)
	return next, identity, nil
}

func (s *suite) publicRuleWorkerFailures(a, b *client, dir string, core *service, listener **ruleListener, ready object) (object, error) {
	s.stage = "rules-worker-failure-fixed-images"
	original, e := fixedWorkerFile(workerOriginal)
	if e != nil {
		return nil, e
	}
	hash := sha256.Sum256(original)
	images := [5][32]byte{}
	for i := range images {
		data, e := fixedWorkerFile(fmt.Sprintf("/home/arxwall-supervision/fixture-%d", i+1))
		if e != nil {
			return nil, e
		}
		images[i] = sha256.Sum256(data)
	}
	identities := [5]syscall.Stat_t{}
	for i := range images {
		ready, identities[i], e = s.ruleWorkerFaultCase(i+1, a, b, dir, core, listener, ready, images[i], hash)
		if e != nil {
			return nil, e
		}
	}
	s.stage = publicWorkerChecks[5]
	data, e := fixedWorkerFile(workerTarget)
	if e != nil || sha256.Sum256(data) != hash {
		return nil, errContract
	}
	for i := range identities {
		if !archivedRuleFailure(i+1, &identities[i]) {
			return nil, errContract
		}
	}
	s.pass(s.stage)
	return ready, nil
}
