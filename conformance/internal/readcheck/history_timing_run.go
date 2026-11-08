// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"math/big"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func nextHistoryGeneration(id string) string {
	if !validGeneration(id) || sequence(id) == ^uint64(0) {
		return ""
	}
	return strings.Split(id, ".")[0] + "." + strconv.FormatUint(sequence(id)+1, 10)
}

// Check the actual ps row for the process handle we own; the row never grants
// authority to signal another process. Neither raw rows nor PIDs are exported.
func ownedHistoryCoreState(data []byte, pid int, stopped bool) bool {
	fields := strings.Fields(string(data))
	if pid <= 0 || len(data) > 256 || len(fields) != 6 || fields[0] != strconv.Itoa(pid) || len(fields[5]) > 32 {
		return false
	}
	for _, authority := range fields[1:5] {
		if authority != "32767" {
			return false
		}
	}
	state, cpu, suffix := strings.Cut(fields[5], "/")
	if suffix {
		n, e := strconv.ParseUint(cpu, 10, 32)
		if e != nil || strconv.FormatUint(n, 10) != cpu {
			return false
		}
	}
	if state == "" || !strings.ContainsRune("RSDIT", rune(state[0])) || (state[0] == 'T') != stopped {
		return false
	}
	for _, flag := range state[1:] {
		if !strings.ContainsRune("<>cNpsUuVX+", flag) {
			return false
		}
	}
	return true
}
func historyCoreChildless(data []byte, pid int) bool {
	fields := strings.Fields(string(data))
	if pid <= 0 || len(fields) == 0 || len(fields) > 65536 {
		return false
	}
	for _, field := range fields {
		n, e := strconv.ParseUint(field, 10, 31)
		if e != nil || strconv.FormatUint(n, 10) != field || n == uint64(pid) {
			return false
		}
	}
	return true
}
func (s *suite) historyProcessState(core *service, stopped bool) bool {
	pid := core.cmd.Process.Pid
	row, ok := command(s.ctx, "/bin/ps", "-p", strconv.Itoa(pid), "-o", "pid=,ruid=,uid=,rgid=,gid=,stat=")
	return ok && ownedHistoryCoreState(row, pid, stopped)
}
func (s *suite) historyNoChildren(core *service) bool {
	parents, ok := command(s.ctx, "/bin/ps", "-A", "-o", "ppid=")
	return ok && historyCoreChildless(parents, core.cmd.Process.Pid)
}

// Delay only the launched Core. Fixed elapsed time and native STOP/CONT create
// the gap; there is no clock, collector, counter or interface injection selector.
func (s *suite) suspendHistoryCore(core *service) (resume func() bool, err error) {
	return s.pauseOwnedHistoryCore(core, 35*time.Second)
}

// A zero-duration pause holds an idle, childless owned Core across a native
// fixture transition and independent lower read; it does not induce a clock gap.
func (s *suite) pauseOwnedHistoryCore(core *service, duration time.Duration) (resume func() bool, err error) {
	stage := s.stage
	s.stage = stage + "/owned-process-state"
	if core == nil || core.cmd == nil || core.cmd.Process == nil || !s.historyProcessState(core, false) || core.cmd.Process.Signal(syscall.SIGSTOP) != nil {
		return nil, errContract
	}
	paused := true
	resume = func() bool {
		if !paused {
			return true
		}
		if core.cmd.Process.Signal(syscall.SIGCONT) != nil {
			core.kill()
			return false
		}
		paused = false
		return true
	}
	defer func() {
		if err != nil && !resume() {
			err = errContract
		}
		if err == nil {
			s.stage = stage
		}
	}()
	s.stage = stage + "/stopped-before-pause"
	until := time.Now().Add(3 * time.Second)
	for !s.historyProcessState(core, true) {
		if time.Now().After(until) || waitHistoryPause(s.ctx, 20*time.Millisecond) != nil {
			return resume, errContract
		}
	}
	s.stage = stage + "/childless-before-pause"
	if !s.historyNoChildren(core) {
		return resume, errContract
	}
	s.stage = stage + "/stopped-after-pause"
	if waitHistoryPause(s.ctx, duration) != nil || !s.historyProcessState(core, true) {
		return resume, errContract
	}
	s.stage = stage + "/childless-after-pause"
	if !s.historyNoChildren(core) {
		return resume, errContract
	}
	return resume, nil
}
func waitHistoryPause(ctx context.Context, duration time.Duration) error {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Require the exact old window as the prefix and exactly one new, adjacent,
// native-ready point. A decrease, identity change or failed collection is a
// different case and cannot be used to qualify this delayed-sampling gap.
func delayedHistoryGap(before, after object) bool {
	old, oe := history(before, "lo0", generation(before))
	points, pe := history(after, "lo0", generation(after))
	if oe != nil || pe != nil || len(points) != len(old)+1 || generation(after) != nextHistoryGeneration(generation(before)) || !reflect.DeepEqual(old, points[:len(old)]) {
		return false
	}
	a, b := old[len(old)-1], points[len(points)-1]
	if a["generation"] != generation(before) || b["generation"] != generation(after) || a["counter_status"] != "ready" || b["counter_status"] != "ready" || a["interface_status"] != "ready" || b["interface_status"] != "ready" || !sameClues(a["identity"], b["identity"]) || !bytesPair(a["totals"]) || !bytesPair(b["totals"]) || b["delta"] != nil || b["continuity"] != "timing-gap" {
		return false
	}
	previous, current := timeValue(a["counter_completed"]), timeValue(b["counter_completed"])
	if current.Sub(previous) <= 30*time.Second || timeValue(a["counter_started"]).After(previous) || timeValue(b["counter_started"]).Before(previous) || timeValue(b["counter_started"]).After(current) {
		return false
	}
	for _, key := range []string{"received_bytes", "sent_bytes"} {
		x, _ := new(big.Int).SetString(text(obj(a["totals"])[key]), 10)
		y, _ := new(big.Int).SetString(text(obj(b["totals"])[key]), 10)
		if y.Cmp(x) < 0 {
			return false
		}
	}
	return true
}
func resumedTimingHistory(gap, resumed object) bool {
	old, oe := history(gap, "lo0", generation(gap))
	points, pe := history(resumed, "lo0", generation(resumed))
	if oe != nil || pe != nil || len(points) <= len(old) || old[len(old)-1]["continuity"] != "timing-gap" || !reflect.DeepEqual(old, points[:len(old)]) {
		return false
	}
	for i := len(old); i < len(points); i++ {
		if points[i]["generation"] != nextHistoryGeneration(text(points[i-1]["generation"])) || !continuousPair(points[i-1], points[i]) {
			return false
		}
	}
	return true
}
func (s *suite) faultTiming(a, b *client, dir string, core *service, previous object) bool {
	s.stage = "history-owned-core-pause-native-timing-gap-and-pinned-views"
	before, e := s.faultNative(a, generation(previous))
	if e != nil {
		return false
	}
	// A collection racing the stop must fail qualification, not silently pick a
	// different predecessor or mistake an in-flight deadline for a timing gap.
	idle, e := api(a, s.ctx, "/api/v1/observations/current", 200)
	if e != nil || !summary(idle) || generation(idle) != generation(before) || obj(idle["observation"])["collecting"] != false {
		return false
	}
	s.stage += "/observed-suspension"
	resume, e := s.suspendHistoryCore(core)
	if e != nil {
		return false
	}
	defer resume()
	s.stage = strings.TrimSuffix(s.stage, "/observed-suspension")
	gap, e := s.faultNativeResume(a, generation(before), resume)
	if e != nil {
		return false
	}
	stage := s.stage
	s.stage = stage + "/exact-gap-source-and-prefix"
	if !s.historyProcessState(core, false) || !delayedHistoryGap(before, gap) {
		return false
	}
	s.stage = stage
	if !s.faultCompare(a, b, dir, gap) || !s.faultCompare(a, b, dir, before) {
		return false
	}
	s.pass(s.stage)
	s.stage = "history-timing-recovery-continuous-deltas-without-gap-bridge"
	resumed, e := s.faultNative(a, generation(gap))
	if e != nil {
		return false
	}
	points, e := history(resumed, "lo0", generation(resumed))
	if e != nil || !resumedTimingHistory(gap, resumed) || !s.faultCompare(a, b, dir, resumed) || !s.faultCompare(a, b, dir, gap) || !s.faultCompare(a, b, dir, before) {
		return false
	}
	// The newer window must retain the gap and its full prefix. Periodic ticks
	// may add another eligible sample before the explicit next refresh.
	gapPoints, _ := history(gap, "lo0", generation(gap))
	for i := len(gapPoints); i < len(points); i++ {
		selected, e := api(a, s.ctx, historyPath("lo0", text(points[i]["generation"])), 200)
		if e != nil || !s.rawCounterOracle(a, points[:i+1], "lo0") || !s.faultCompare(a, b, dir, selected) {
			return false
		}
	}
	s.pass(s.stage)
	return true
}
