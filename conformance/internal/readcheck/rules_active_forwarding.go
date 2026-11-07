// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"crypto/sha256"
	"io"
	"os"
	"syscall"
	"time"
)

var activeForwardingKilledChecks = []string{
	"actual-active-supervisor-leaf-readonly-pf-closed-output",
	"owned-listener-sigkill-same-reparented-live-workers",
	"natural-supervisor-cleanup-no-controller-worker-signals",
	"same-inode-marked-journal-no-survivors",
	"retained-socket-no-listener", "same-core-native-api-cli",
	"stale-rule-facts-times-selection-retained",
}
var activeForwardingRecoveredChecks = []string{
	"retained-endpoint-restart-refused", "marked-journal-restart-refused-without-socket",
	"idle-owned-core-pause-intact-failed-inode-archive",
	"original-worker-restored-new-empty-state",
	"same-listener-entry-worker-native-rules-recovered",
	"same-core-context-credential", "stale-selection-unchanged",
}

// This fixed profile is separate from idle and held-admission faults. Only
// the existing owned listener handle is killed; discovered worker IDs are read.
func RunRulesActiveForwarding(ctx context.Context, c RuleConfig, input io.Reader, output io.Writer) error {
	return runRulesForwarding(ctx, c, input, output, ruleForwardingActiveFault)
}

type ruleActiveForwarding struct {
	s        *suite
	core     *service
	listener **service
	client   *client
	stable   func(string) (object, error)
	selected func(object) (object, error)
	oracle   func() ([]object, error)
	original [32]byte
	journal  os.FileInfo
	actors   ruleActiveActors
	parent   int
	archive  syscall.Stat_t
}

func drainForwardingRuleListener(ctx context.Context, listener *service) bool {
	if listener.cmd.Process.Signal(syscall.SIGTERM) != nil {
		return false
	}
	select {
	case <-listener.done:
		return listener.err == nil
	case <-ctx.Done():
	case <-time.After(15 * time.Second):
	}
	return false
}

func (r *ruleActiveForwarding) prepare(prior object) (baseline object, err error) {
	r.s.stage = "active-forwarding/drained-native-predecessor"
	data, e := fixedWorkerFile(workerOriginal)
	if e != nil {
		return nil, errContract
	}
	r.original = sha256.Sum256(data)
	fixture, e := fixedWorkerFile("/home/arxwall-supervision/fixture-1")
	lower, oe := r.oracle()
	if e != nil || oe != nil {
		return nil, errContract
	}
	if _, e = r.stable(generation(prior)); e != nil || !drainForwardingRuleListener(r.s.ctx, *r.listener) {
		return nil, errContract
	}
	*r.listener = nil
	if !ruleJournal("") || !workerClean(r.s.ctx) || !admissionNoSurvivors(r.s.ctx) || !removeOwnedRuleSocket() {
		return nil, errContract
	}
	idle, e := r.s.ruleIdle(r.client)
	if e != nil {
		return nil, errContract
	}
	baseline, e = r.selected(idle)
	rows, next, pe := rulePage(baseline, generation(idle))
	upper, oe := r.oracle()
	if e != nil || pe != nil || oe != nil || next != "" || !ruleBracket(lower, rows, upper) {
		return nil, errContract
	}
	r.s.stage = "active-forwarding/fixed-worker-installation"
	resume, e := r.s.pauseRuleCore(r.core)
	if e != nil {
		return nil, errContract
	}
	defer func() {
		if !resume() {
			err = errContract
		}
	}()
	if !installWorker(r.s.ctx, "/home/arxwall-supervision/fixture-1", sha256.Sum256(fixture)) {
		return nil, errContract
	}
	r.journal, e = os.Lstat(ruleMark)
	if e != nil || r.journal.Size() != 0 {
		return nil, errContract
	}
	*r.listener, e = forwardingRuleListener(r.s.ctx)
	if e != nil || !resume() || !r.s.ruleCoreState(r.core, false) || !r.s.pfRefresh(r.client) {
		return nil, errContract
	}
	r.parent = (*r.listener).cmd.Process.Pid
	r.s.stage = "active-forwarding/live-worker-witness"
	r.actors, e = r.s.ruleActiveStartWitness(&ruleListener{cmd: (*r.listener).cmd})
	if e != nil {
		return nil, errContract
	}
	r.s.stage = "active-forwarding/repeat-immediate-pre-kill-witness"
	actors, ok := r.s.ruleActiveWitness(r.parent, false)
	if !ok || actors != r.actors || !ruleJournal("!") {
		return nil, errContract
	}
	return baseline, nil
}

func (r *ruleActiveForwarding) marked() bool {
	now, e := os.Lstat(ruleMark)
	if e != nil || r.journal == nil || !os.SameFile(r.journal, now) {
		return false
	}
	st, ok := now.Sys().(*syscall.Stat_t)
	return ok && safeRuleMarker(st) && ruleJournal("!")
}

func (r *ruleActiveForwarding) afterKill() error {
	r.s.stage = "active-forwarding/same-live-reparented-workers"
	actors, ok := r.s.ruleActiveWitness(r.parent, true)
	if !ok || actors != r.actors || !r.marked() {
		return errContract
	}
	r.s.stage = "active-forwarding/natural-worker-cleanup"
	if !r.s.ruleActiveGone() || !r.idle() {
		return errContract
	}
	return nil
}

func (r *ruleActiveForwarding) idle() bool {
	return r.marked() && admissionNoSurvivors(r.s.ctx) && workerClean(r.s.ctx) && r.marked()
}

func (r *ruleActiveForwarding) recover() (err error) {
	if !ruleRestartRefused(r.s.ctx) || !r.idle() {
		return errContract
	}
	if _, e := os.Lstat(ruleSocket); !os.IsNotExist(e) {
		return errContract
	}
	if _, e := r.s.ruleIdle(r.client); e != nil {
		return errContract
	}
	resume, e := r.s.pauseRuleCore(r.core)
	if e != nil {
		return errContract
	}
	defer func() {
		if !resume() {
			err = errContract
		}
	}()
	if !r.idle() {
		return errContract
	}
	r.archive, e = archiveRuleFailure(14)
	archived, ae := os.Lstat(ruleArchivePath(14))
	if e != nil || ae != nil || !os.SameFile(r.journal, archived) || !installWorker(r.s.ctx, workerOriginal, r.original) {
		return errContract
	}
	*r.listener, e = forwardingRuleListener(r.s.ctx)
	if e != nil {
		return errContract
	}
	if !resume() || !r.s.ruleCoreState(r.core, false) || waitHistoryPause(r.s.ctx, 1800*time.Millisecond) != nil {
		return errContract
	}
	return nil
}

func (r *ruleActiveForwarding) restored() bool {
	data, e := fixedWorkerFile(workerTarget)
	return e == nil && sha256.Sum256(data) == r.original && archivedRuleFailure(14, &r.archive)
}
