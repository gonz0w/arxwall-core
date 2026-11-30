// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var publicWorkerChecks = []string{
	"rules-worker-closed-output-stall-stale-interlock-and-recovery",
	"rules-worker-output-holding-descendant-stale-interlock-and-recovery",
	"rules-worker-output-overflow-stale-interlock-and-recovery",
	"rules-worker-complete-frame-failed-exit-stale-interlock-and-recovery",
	"rules-worker-malformed-successful-frame-stale-interlock-and-recovery",
	"rules-worker-failure-archives-and-original-image-preserved",
}

func ruleRetainedFailure(before, after object) bool {
	if _, _, e := rulePage(before, generation(before)); e != nil {
		return false
	}
	if _, _, e := rulePage(after, generation(after)); e != nil {
		return false
	}
	if strings.Split(generation(before), ".")[0] != strings.Split(generation(after), ".")[0] || sequence(generation(after)) <= sequence(generation(before)) {
		return false
	}
	old, current := obj(before["section"]), obj(after["section"])
	if current["state"] != "stale" || current["latest_status"] != "native-error" || old["count"] == nil || timeValue(current["attempt_started"]).Before(timeValue(old["attempt_completed"])) {
		return false
	}
	for _, k := range []string{"scope", "scanned", "page"} {
		if !reflect.DeepEqual(before[k], after[k]) {
			return false
		}
	}
	for _, k := range []string{"count", "facts_started", "facts_completed"} {
		if !reflect.DeepEqual(old[k], current[k]) {
			return false
		}
	}
	return true
}

func rulePinnedWorkerFacts(before, after object) bool {
	if generation(before) != generation(after) || !ruleMetadata(after, generation(before)) {
		return false
	}
	for _, k := range []string{"scope", "scanned", "page"} {
		if !reflect.DeepEqual(before[k], after[k]) {
			return false
		}
	}
	for k, value := range obj(before["section"]) {
		if k != "state" && !reflect.DeepEqual(value, obj(after["section"])[k]) {
			return false
		}
	}
	if obj(after["section"])["latest_status"] != "ready" || timeValue(obj(after["observation"])["as_of"]).Sub(timeValue(obj(after["section"])["facts_completed"])) > 30*time.Second {
		return obj(after["section"])["state"] == "stale"
	}
	return obj(after["section"])["state"] == "ready"
}

func ownedRuleCoreState(data []byte, pid int, stopped bool) bool {
	f := strings.Fields(string(data))
	if len(f) != 6 || len(data) > 256 || pid <= 0 || f[0] != strconv.Itoa(pid) {
		return false
	}
	for _, id := range f[1:5] {
		if id != "65534" {
			return false
		}
	}
	// Reuse independent native state syntax only after checking this role's IDs.
	for i := 1; i <= 4; i++ {
		f[i] = "32767"
	}
	return ownedHistoryCoreState([]byte(strings.Join(f, " ")), pid, stopped)
}

func (s *suite) ruleCoreState(core *service, stopped bool) bool {
	if core == nil || core.cmd == nil || core.cmd.Process == nil {
		return false
	}
	pid := core.cmd.Process.Pid
	data, ok := command(s.ctx, "/bin/ps", "-p", strconv.Itoa(pid), "-o", "pid=,ruid=,uid=,rgid=,gid=,stat=")
	return ok && ownedRuleCoreState(data, pid, stopped)
}

func (s *suite) ruleIdle(a *client) (object, error) {
	until := time.Now().Add(20 * time.Second)
	for time.Now().Before(until) && s.ctx.Err() == nil {
		v, e := api(a, s.ctx, "/api/v1/observations/current", 200)
		if e != nil || !summary(v) {
			return nil, errContract
		}
		if obj(v["observation"])["collecting"] == false {
			return v, nil
		}
		select {
		case <-s.ctx.Done():
			return nil, errContract
		case <-time.After(20 * time.Millisecond):
		}
	}
	return nil, errContract
}

func (s *suite) pauseRuleCore(core *service) (func() bool, error) {
	if core == nil || core.cmd == nil || core.cmd.Process == nil {
		return nil, errContract
	}
	base := s.stage
	ops := rulePauseOps{
		state: func(ctx context.Context) rulePauseState {
			select {
			case <-core.done:
				return rulePauseInvalid
			default:
			}
			data, ok := command(ctx, "/bin/ps", "-p", strconv.Itoa(core.cmd.Process.Pid), "-o", "pid=,ruid=,uid=,rgid=,gid=,stat=")
			if !ok {
				return rulePauseInvalid
			}
			if ownedRuleCoreState(data, core.cmd.Process.Pid, false) {
				return rulePauseRunning
			}
			if ownedRuleCoreState(data, core.cmd.Process.Pid, true) {
				return rulePauseStopped
			}
			return rulePauseInvalid
		},
		children: func(ctx context.Context) (bool, bool) {
			data, ok := command(ctx, "/bin/ps", "-A", "-o", "ppid=")
			if !ok {
				return false, false
			}
			return rulePauseChildren(data, core.cmd.Process.Pid)
		},
		signal: func(signal syscall.Signal) bool {
			select {
			case <-core.done:
				return false
			default:
			}
			return core.cmd.Process.Signal(signal) == nil
		},
		wait: waitHistoryPause,
	}
	resume, detail, err := acquireRulePause(s.ctx, ops)
	if err != nil {
		if resume != nil && !resume() {
			core.kill()
		}
		s.stage = base + "/" + detail
		return nil, err
	}
	return func() bool {
		if !resume() {
			core.kill()
			return false
		}
		return true
	}, nil
}

func safeRuleMarker(st *syscall.Stat_t) bool {
	return st != nil && st.Mode&syscall.S_IFMT == syscall.S_IFREG && st.Mode&07777 == 0600 && st.Uid == 0 && st.Gid == 0 && st.Nlink == 1 && st.Size == 1 && st.Ino != 0
}
func sameRuleMarker(a, b *syscall.Stat_t) bool {
	return safeRuleMarker(a) && safeRuleMarker(b) && a.Dev == b.Dev && a.Ino == b.Ino
}
func ruleArchivePath(mode int) string {
	if mode == 14 {
		return "/home/arxwall-listener-state/dispatch-fault-1.state"
	}
	if mode >= 6 && mode <= 13 {
		return fmt.Sprintf("/home/arxwall-listener-state/admission-fault-%d.state", mode-5)
	}
	if mode < 1 || mode > 5 {
		return ""
	}
	return fmt.Sprintf("/home/arxwall-listener-state/worker-fault-%d.state", mode)
}

// Preserve the original failed inode; exclusively create fresh test-only state.
// No truncation, caller-selected path, product reset or discovered PID signal.
func archiveRuleFailure(mode int) (identity syscall.Stat_t, err error) {
	archive := ruleArchivePath(mode)
	if archive == "" {
		return identity, errContract
	}
	dir, e := os.Lstat("/home/arxwall-listener-state")
	if e != nil || !dir.IsDir() || dir.Mode().Perm() != 0700 {
		return identity, errContract
	}
	ds, ok := dir.Sys().(*syscall.Stat_t)
	if !ok || ds.Uid != 0 || ds.Gid != 0 {
		return identity, errContract
	}
	if _, e = os.Lstat(archive); !os.IsNotExist(e) {
		return identity, errContract
	}
	f, e := os.OpenFile(ruleMark, os.O_RDWR|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return identity, errContract
	}
	defer func() {
		if f.Close() != nil {
			err = errContract
		}
	}()
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil || syscall.Fstat(int(f.Fd()), &identity) != nil || !safeRuleMarker(&identity) {
		return identity, errContract
	}
	var named syscall.Stat_t
	if syscall.Lstat(ruleMark, &named) != nil || !sameRuleMarker(&identity, &named) || !ruleJournal("!") {
		return identity, errContract
	}
	var content [1]byte
	if n, readErr := f.ReadAt(content[:], 0); n != 1 || readErr != nil || content[0] != '!' {
		return identity, errContract
	}
	if os.Rename(ruleMark, archive) != nil || syscall.Lstat(archive, &named) != nil || !sameRuleMarker(&identity, &named) {
		return identity, errContract
	}
	freshFile, e := os.OpenFile(ruleMark, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return identity, errContract
	}
	e = freshFile.Sync()
	closed := freshFile.Close()
	if e != nil || closed != nil {
		return identity, errContract
	}
	var fresh syscall.Stat_t
	if syscall.Lstat(ruleMark, &fresh) != nil || fresh.Mode&syscall.S_IFMT != syscall.S_IFREG || fresh.Mode&07777 != 0600 || fresh.Uid != 0 || fresh.Gid != 0 || fresh.Nlink != 1 || fresh.Size != 0 || fresh.Dev == identity.Dev && fresh.Ino == identity.Ino {
		return identity, errContract
	}
	if !archivedRuleFailure(mode, &identity) || !ruleJournal("") {
		return identity, errContract
	}
	return identity, nil
}
func archivedRuleFailure(mode int, identity *syscall.Stat_t) bool {
	path := ruleArchivePath(mode)
	if path == "" {
		return false
	}
	var now syscall.Stat_t
	if syscall.Lstat(path, &now) != nil || !sameRuleMarker(identity, &now) {
		return false
	}
	data, e := os.ReadFile(path)
	return e == nil && string(data) == "!"
}
func removeOwnedRuleSocket() bool {
	f, e := os.Lstat(ruleSocket)
	if e != nil || f.Mode()&os.ModeSocket == 0 || f.Mode().Perm() != 0660 {
		return false
	}
	st, ok := f.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && st.Gid == 65534 && st.Nlink == 1 && os.Remove(ruleSocket) == nil
}
