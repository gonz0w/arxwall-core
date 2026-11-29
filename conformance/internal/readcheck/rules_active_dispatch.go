// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"os/exec"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const ruleActiveKind = "independent-active-request-cohort-dispatch-admission-peer-worker-rule-composition-not-full-m1-acceptance"

var ruleActiveChecks = []string{
	"rules-active-dispatch-native-lineage-and-readonly-pf-witness",
	"rules-active-dispatch-listener-kill-survivor-cleanup-and-stale-interlock",
	"rules-active-dispatch-explicit-archive-and-native-public-recovery",
}

type ruleActiveActors struct{ supervisor, leaf int }

// Passive inventories never authorize signalling discovered IDs. The only
// injected signal targets the listener exec.Cmd owned by this controller.
func ruleActiveLineage(data []byte, parent int, orphan bool) (ruleActiveActors, bool) {
	if parent <= 0 || len(data) == 0 || len(data) > 2<<20 || data[len(data)-1] != '\n' {
		return ruleActiveActors{}, false
	}
	type row struct{ pid, ppid int }
	workers := []row{}
	seen := map[int]bool{}
	foundParent := false
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		f := strings.Fields(line)
		if len(f) != 7 {
			return ruleActiveActors{}, false
		}
		values := [6]int{}
		for i := range values {
			n, e := strconv.Atoi(f[i])
			if e != nil || n < 0 || n > 1<<30 || strconv.Itoa(n) != f[i] {
				return ruleActiveActors{}, false
			}
			values[i] = n
		}
		if values[0] == 0 || seen[values[0]] {
			return ruleActiveActors{}, false
		}
		seen[values[0]] = true
		if values[0] == parent {
			if orphan || f[6] != "listener" || (values[2] != 0 || values[3] != 0 || values[4] != 0 || values[5] != 0) {
				return ruleActiveActors{}, false
			}
			foundParent = true
		}
		reserved := false
		for _, id := range values[2:] {
			if id == 32765 {
				reserved = true
			}
		}
		if f[6] == "worker" || reserved {
			if f[6] != "worker" {
				return ruleActiveActors{}, false
			}
			for _, id := range values[2:] {
				if id != 32765 {
					return ruleActiveActors{}, false
				}
			}
			workers = append(workers, row{values[0], values[1]})
		} else if values[1] == parent {
			return ruleActiveActors{}, false
		}
	}
	if len(workers) != 2 || (!orphan && !foundParent) {
		return ruleActiveActors{}, false
	}
	ancestor := parent
	if orphan {
		ancestor = 1
	}
	for i, w := range workers {
		other := workers[1-i]
		if w.ppid == ancestor && other.ppid == w.pid {
			return ruleActiveActors{w.pid, other.pid}, true
		}
	}
	return ruleActiveActors{}, false
}

// fstat's fixed /dev/pf operand filters by the actual vnode. Require exactly
// the two independently identified roles, FD 3, read-only; do not infer from names.
func ruleActiveReadonly(flags string) bool {
	// Native fstat may append close-on-exec/fork and pledge metadata. Only r
	// grants access here; w or unfamiliar/repeated/reordered flags must fail.
	for _, expected := range []string{"r", "re", "rf", "rp", "ref", "rep", "rfp", "refp"} {
		if flags == expected {
			return true
		}
	}
	return false
}
func ruleActivePF(data []byte, actors ruleActiveActors) bool {
	if actors.supervisor <= 0 || actors.leaf <= 0 || actors.supervisor == actors.leaf || len(data) == 0 || len(data) > 65536 || data[len(data)-1] != '\n' {
		return false
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) != 3 || strings.Join(strings.Fields(lines[0]), " ") != "USER CMD PID FD DEV INUM MODE R/W SZ|DV NAME" {
		return false
	}
	seen := map[int]bool{}
	var identity []string
	for _, line := range lines[1:] {
		f := strings.Fields(line)
		if len(f) != 10 {
			return false
		}
		pid, e := strconv.Atoi(f[2])
		if e != nil || strconv.Itoa(pid) != f[2] || (pid != actors.supervisor && pid != actors.leaf) || seen[pid] || f[1] != "worker" || f[3] != "3" || !ruleActiveReadonly(f[7]) || f[9] != "/dev/pf" {
			return false
		}
		mode, e := strconv.ParseUint(f[6], 8, 32)
		if e != nil || mode&syscall.S_IFMT != syscall.S_IFCHR {
			return false
		}
		seen[pid] = true
		vnode := []string{f[4], f[5], f[6], f[8]}
		if identity != nil && !reflect.DeepEqual(identity, vnode) {
			return false
		}
		identity = vnode
	}
	return seen[actors.supervisor] && seen[actors.leaf]
}
func (s *suite) ruleActiveWitness(parent int, orphan bool) (ruleActiveActors, bool) {
	base := s.stage
	s.stage = base + "/native-process-inventory"
	data, ok := command(s.ctx, "/bin/ps", "-axo", "pid=,ppid=,ruid=,uid=,rgid=,gid=,ucomm=")
	if !ok {
		return ruleActiveActors{}, false
	}
	s.stage = base + "/exact-process-lineage"
	actors, ok := ruleActiveLineage(data, parent, orphan)
	if !ok {
		return ruleActiveActors{}, false
	}
	s.stage = base + "/native-pf-filtered-descriptors"
	data, ok = command(s.ctx, "/usr/bin/fstat", "-n", "/dev/pf")
	if !ok {
		return ruleActiveActors{}, false
	}
	s.stage = base + "/readonly-pf-role-and-vnode-shape"
	if !ruleActivePF(data, actors) {
		return ruleActiveActors{}, false
	}
	s.stage = base + "/native-leaf-descriptors"
	data, ok = command(s.ctx, "/usr/bin/fstat", "-n", "-p", strconv.Itoa(actors.leaf))
	if !ok {
		return ruleActiveActors{}, false
	}
	s.stage = base + "/closed-leaf-output-and-capability-shape"
	slots, ok := pfDescriptorTable(data, actors.leaf)
	if !ok || !reflect.DeepEqual(slots, []int{0, 2, 3}) {
		return ruleActiveActors{}, false
	}
	s.stage = base
	return actors, true
}

func (s *suite) ruleActiveStartWitness(listener *ruleListener) (ruleActiveActors, error) {
	ctx, cancel := context.WithTimeout(s.ctx, 2*time.Second)
	defer cancel()
	bounded := *s
	bounded.ctx = ctx
	base := s.stage
	for ctx.Err() == nil {
		bounded.stage = base
		actors, ok := bounded.ruleActiveWitness(listener.cmd.Process.Pid, false)
		if ok && ruleJournal("!") {
			return actors, nil
		}
		if waitHistoryPause(ctx, 10*time.Millisecond) != nil {
			break
		}
	}
	s.stage = bounded.stage
	return ruleActiveActors{}, errContract
}
func killOwnedRuleListener(ctx context.Context, listener **ruleListener) bool {
	if *listener == nil || (*listener).cmd.Process.Signal(syscall.SIGKILL) != nil {
		return false
	}
	select {
	case e := <-(*listener).done:
		*listener = nil
		var exit *exec.ExitError
		if !errors.As(e, &exit) {
			return false
		}
		st, ok := exit.Sys().(syscall.WaitStatus)
		return ok && st.Signaled() && st.Signal() == syscall.SIGKILL
	case <-ctx.Done():
		return false
	case <-time.After(2 * time.Second):
		return false
	}
}
func (s *suite) ruleActiveGone() bool {
	ctx, cancel := context.WithTimeout(s.ctx, 6*time.Second)
	defer cancel()
	for ctx.Err() == nil {
		if admissionNoSurvivors(ctx) && workerClean(ctx) {
			return true
		}
		if waitHistoryPause(ctx, 10*time.Millisecond) != nil {
			break
		}
	}
	return false
}

func (s *suite) ruleActiveDispatch(a, b *client, dir string, core *service, listener **ruleListener, prior object) (next object, err error) {
	s.stage = ruleActiveChecks[0] + "/native-predecessor"
	original, e := fixedWorkerFile(workerOriginal)
	if e != nil {
		return nil, e
	}
	originalHash := sha256.Sum256(original)
	fixture, e := fixedWorkerFile("/home/arxwall-supervision/fixture-1")
	if e != nil {
		return nil, e
	}
	fixtureHash := sha256.Sum256(fixture)
	lower, e := s.ruleOracle()
	if e != nil {
		return nil, e
	}
	if _, e = s.ruleStable(a, generation(prior)); e != nil {
		return nil, e
	}
	if (*listener).stop() != nil {
		*listener = nil
		return nil, errContract
	}
	*listener = nil
	if !ruleJournal("") || !workerClean(s.ctx) || !admissionNoSurvivors(s.ctx) || !removeOwnedRuleSocket() {
		return nil, errContract
	}
	idle, e := s.ruleIdle(a)
	if e != nil {
		return nil, e
	}
	baseline, e := api(a, s.ctx, ruleResource+"?generation="+generation(idle), 200)
	rows, _, pe := rulePage(baseline, generation(idle))
	upper, oe := s.ruleOracle()
	if e != nil || pe != nil || oe != nil || !ruleBracket(lower, rows, upper) {
		return nil, errContract
	}
	pages, e := rulePressurePages(s.ctx, a, baseline)
	if e != nil {
		return nil, e
	}
	resume, e := s.pauseRuleCore(core)
	if e != nil {
		return nil, e
	}
	defer func() {
		if !resume() {
			err = errContract
		}
	}()
	s.stage = ruleActiveChecks[0] + "/fixed-installation"
	if !installWorker(s.ctx, "/home/arxwall-supervision/fixture-1", fixtureHash) {
		return nil, errContract
	}
	journal, e := os.Lstat(ruleMark)
	if e != nil || journal.Size() != 0 {
		return nil, errContract
	}
	*listener, e = startRuleListener(s.ctx)
	if e != nil {
		return nil, errContract
	}
	// Accumulate at least two refresh tokens even from an empty bucket: one
	// trigger and at least one accepted cohort member. No HTTP runs paused.
	if waitHistoryPause(s.ctx, 3500*time.Millisecond) != nil || !resume() || !s.ruleCoreState(core, false) || !s.pfRefresh(a) {
		return nil, errContract
	}
	s.stage = ruleActiveChecks[0] + "/live-witness"
	actors, e := s.ruleActiveStartWitness(*listener)
	if e != nil {
		return nil, e
	}
	parent := (*listener).cmd.Process.Pid
	s.stage = rulePressureCheck
	pressure, e := rulePressureCohort(s.ctx, a, pages)
	if e != nil {
		return nil, e
	}
	// Witness the same active capabilities again immediately before injection.
	s.stage = ruleActiveChecks[0] + "/repeat-pre-kill-witness"
	again, ok := s.ruleActiveWitness(parent, false)
	if !ok || again != actors || !ruleJournal("!") {
		return nil, errContract
	}
	s.pass(ruleActiveChecks[0])
	s.report.RulePressure = &pressure
	s.pass(rulePressureCheck)
	s.stage = ruleActiveChecks[1] + "/owned-listener-kill"
	if !killOwnedRuleListener(s.ctx, listener) {
		return nil, errContract
	}
	s.stage = ruleActiveChecks[1] + "/live-reparented-survivors"
	survivors, ok := s.ruleActiveWitness(parent, true)
	if !ok || survivors != actors || !ruleJournal("!") {
		return nil, errContract
	}
	s.stage = ruleActiveChecks[1] + "/natural-supervisor-cleanup"
	if !s.ruleActiveGone() || !ruleJournal("!") {
		return nil, errContract
	}
	marked, e := os.Lstat(ruleMark)
	if e != nil || !os.SameFile(journal, marked) {
		return nil, errContract
	}
	st, ok := marked.Sys().(*syscall.Stat_t)
	if !ok || !safeRuleMarker(st) {
		return nil, errContract
	}
	failed, e := s.ruleWait(a, generation(baseline), "stale", "native-error")
	if e != nil || obj(failed["os"])["state"] != "ready" {
		return nil, errContract
	}
	page, e := api(a, s.ctx, ruleResource+"?generation="+generation(failed), 200)
	if e != nil || !ruleRetainedFailure(baseline, page) || !s.ruleCompare(a, b, dir, page) || !s.rulePages(a, b, dir, page) {
		return nil, errContract
	}
	pinned, e := api(a, s.ctx, ruleResource+"?generation="+generation(baseline), 200)
	if e != nil || !rulePinnedWorkerFacts(baseline, pinned) || !s.ruleCompare(a, b, dir, pinned) || !s.rulePages(a, b, dir, pinned) {
		return nil, errContract
	}
	if !removeOwnedRuleSocket() || !ruleRestartRefused(s.ctx) || !ruleJournal("!") || !admissionNoSurvivors(s.ctx) || !workerClean(s.ctx) {
		return nil, errContract
	}
	s.pass(ruleActiveChecks[1])
	s.stage = ruleActiveChecks[2] + "/explicit-owned-reconciliation"
	if _, e = s.ruleIdle(a); e != nil {
		return nil, e
	}
	recoverCore, e := s.pauseRuleCore(core)
	if e != nil {
		return nil, e
	}
	defer func() {
		if !recoverCore() {
			err = errContract
		}
	}()
	if !admissionNoSurvivors(s.ctx) || !workerClean(s.ctx) {
		return nil, errContract
	}
	identity, e := archiveRuleFailure(14)
	if e != nil || !installWorker(s.ctx, workerOriginal, originalHash) {
		return nil, errContract
	}
	*listener, e = startRuleListener(s.ctx)
	if e != nil || !recoverCore() || !s.ruleCoreState(core, false) {
		return nil, errContract
	}
	if waitHistoryPause(s.ctx, 1800*time.Millisecond) != nil {
		return nil, errContract
	}
	next, e = s.ruleStable(a, generation(page))
	if e != nil || !s.ruleCompare(a, b, dir, next) || !s.rulePages(a, b, dir, next) || !archivedRuleFailure(14, &identity) {
		return nil, errContract
	}
	old, e := api(a, s.ctx, ruleResource+"?generation="+generation(page), 200)
	if e != nil || !rulePinnedWorkerFacts(page, old) || !s.ruleCompare(a, b, dir, old) || !s.rulePages(a, b, dir, old) {
		return nil, errContract
	}
	s.pass(ruleActiveChecks[2])
	return next, nil
}
