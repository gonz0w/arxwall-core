// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const rulePeerProgram = "/home/arxwall-conformance/rule-peer-denial"
const rulePeerKind = "independent-peer-denial-public-worker-failure-rule-composition-not-full-m1-acceptance"

var rulePeerChecks = []string{
	"rules-wrong-uid-primary-group-no-fact-denials",
	"rules-wrong-uid-supplementary-group-no-fact-denials",
	"rules-correct-uid-wrong-primary-gid-no-fact-denials",
	"rules-mixed-prepared-callers-no-fact-denials",
	"rules-peer-denial-pinned-views-and-native-resumption",
}

type RulePeerEvidence struct {
	Phase   string `json:"phase"`
	Mode    int    `json:"mode"`
	Denials int    `json:"denials"`
}

func validRulePeerProbe(data []byte, mode int) bool {
	v, e := decode(data)
	if e != nil || len(v) != 12 || mode < 1 || mode > 3 || v["kind"] != "independent-rule-peer-denial-probe" || v["profile"] != "openbsd-7.9-amd64" || v["mode"] != json.Number(strconv.Itoa(mode)) {
		return false
	}
	for _, k := range []string{"connected", "eof"} {
		if v[k] != json.Number("32") {
			return false
		}
	}
	for _, k := range []string{"sent_bytes", "received_bytes"} {
		if v[k] != json.Number("0") {
			return false
		}
	}
	for _, k := range []string{"identity_verified", "peer_root_verified", "bounded", "descriptors_restored"} {
		if v[k] != true {
			return false
		}
	}
	return true
}
func rulePeerIDsAbsent(data []byte) bool {
	if len(data) == 0 || len(data) > 2<<20 || data[len(data)-1] != '\n' {
		return false
	}
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		f := strings.Fields(line)
		if len(f) != 5 {
			return false
		}
		for _, field := range f {
			n, e := strconv.ParseUint(field, 10, 31)
			if e != nil || strconv.FormatUint(n, 10) != field {
				return false
			}
		}
		for _, field := range f[1:] {
			if field == "32764" {
				return false
			}
		}
	}
	return true
}
func (s *suite) rulePeerClean() bool {
	data, ok := command(s.ctx, "/bin/ps", "-axo", "pid=,ruid=,uid=,rgid=,gid=")
	return ok && rulePeerIDsAbsent(data) && workerClean(s.ctx)
}

// Canonical native descriptor properties remain private. Exact slots and all
// fstat fields are compared, so displaced capabilities cannot hide behind counts.
func rulePeerDescriptors(data []byte, pid int) ([]string, bool) {
	slots, ok := pfDescriptorTable(data, pid)
	if !ok || !reflect.DeepEqual(slots, []int{0, 1, 2, 3, 4}) {
		return nil, false
	}
	out := make([]string, 5)
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")[1:] {
		f := strings.Fields(line)
		slot := strings.TrimSuffix(f[3], "*")
		n, e := strconv.Atoi(slot)
		if e != nil {
			continue
		}
		out[n] = strings.Join(f[3:], " ")
	}
	return out, true
}
func (s *suite) rulePeerListener(listener *ruleListener) ([]string, bool) {
	if listener == nil || listener.cmd == nil || listener.cmd.Process == nil || !ruleJournal("") {
		return nil, false
	}
	pid := listener.cmd.Process.Pid
	parents, ok := command(s.ctx, "/bin/ps", "-A", "-o", "ppid=")
	if !ok || !historyCoreChildless(parents, pid) {
		return nil, false
	}
	data, ok := command(s.ctx, "/usr/bin/fstat", "-n", "-p", strconv.Itoa(pid))
	if !ok {
		return nil, false
	}
	return rulePeerDescriptors(data, pid)
}
func rulePeerSameFile(path string, before os.FileInfo) bool {
	after, e := os.Lstat(path)
	return e == nil && os.SameFile(before, after) && after.Mode() == before.Mode() && after.Size() == before.Size() && reflect.DeepEqual(fileRuleAuthority(before), fileRuleAuthority(after))
}
func fileRuleAuthority(f os.FileInfo) [3]uint32 {
	if st, ok := f.Sys().(*syscall.Stat_t); ok {
		return [3]uint32{st.Uid, st.Gid, uint32(st.Nlink)}
	}
	return [3]uint32{^uint32(0), 0, 0}
}

// All three permanently dropped clients acknowledge readiness before any is
// released. This proves overlapping prepared process lifetimes, not a claim that
// every short-lived kernel socket is simultaneously live.
func rulePeerMixed(ctx context.Context) string {
	return rulePeerMixedWith(ctx, func(ctx context.Context, mode int) *exec.Cmd {
		return exec.CommandContext(ctx, rulePeerProgram, strconv.Itoa(mode), "mixed")
	})
}

// Private executable seam tests ownership/barrier failures; native execution
// above always chooses the one hash-verified fixed fixture, never caller input.
// The result is empty on success, otherwise a fixed lifecycle label only.
func rulePeerMixedWith(ctx context.Context, create func(context.Context, int) *exec.Cmd) string {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	type child struct {
		release *os.File
		output  io.ReadCloser
	}
	children := []child{}
	var waits sync.WaitGroup
	results := make(chan string, 3)
	defer func() {
		cancel()
		for _, c := range children {
			_ = c.release.Close()
			_ = c.output.Close()
		}
		waits.Wait()
	}()
	for mode := 1; mode <= 3; mode++ {
		r, w, e := os.Pipe()
		if e != nil {
			return "setup/pipe"
		}
		c := create(ctx, mode)
		c.Env = cleanEnvironment()
		c.ExtraFiles = []*os.File{r}
		c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		c.WaitDelay = 2 * time.Second
		c.Cancel = func() error { return syscall.Kill(-c.Process.Pid, syscall.SIGKILL) }
		output, e := c.StdoutPipe()
		if e != nil {
			r.Close()
			w.Close()
			return "setup/stdout"
		}
		if c.Start() != nil {
			r.Close()
			w.Close()
			output.Close()
			return "setup/start"
		}
		r.Close()
		reader := bufio.NewReader(io.LimitReader(output, 4097))
		children = append(children, child{release: w, output: output})
		ready := make(chan bool, 1)
		go func() { line, e := reader.ReadString('\n'); ready <- e == nil && line == "READY\n" }()
		select {
		case ok := <-ready:
			if !ok {
				_ = c.Cancel()
				_ = c.Wait()
				if ctx.Err() != nil {
					return "deadline"
				}
				return "readiness"
			}
		case <-ctx.Done():
			_ = c.Cancel()
			_ = c.Wait()
			return "deadline"
		}
		waits.Add(1)
		go func(mode int) {
			defer waits.Done()
			data, e := io.ReadAll(io.LimitReader(reader, 4097))
			failure := ""
			if e != nil || len(data) > 4096 {
				failure = "read"
			} else if !validRulePeerProbe(data, mode) {
				failure = "invalid-receipt"
			}
			if e := c.Wait(); e != nil && failure == "" {
				failure = "wait"
			}
			if ctx.Err() != nil {
				failure = "deadline"
			}
			results <- failure
		}(mode)
	}
	for _, c := range children {
		if _, e := c.release.Write([]byte{'g'}); e != nil {
			return "release/write"
		}
		if c.release.Close() != nil {
			return "release/close"
		}
	}
	for range 3 {
		select {
		case failure := <-results:
			if failure != "" {
				return failure
			}
		case <-ctx.Done():
			return "deadline"
		}
	}
	return ""
}
func (s *suite) rulePeerDenials(a, b *client, dir string, core *service, listener *ruleListener, prior object) (next object, err error) {
	s.stage = "rules-peer-denial-owned-idle-precondition"
	if _, e := fixedWorkerFile(rulePeerProgram); e != nil {
		return nil, e
	}
	s.stage = "rules-peer-denial-owned-idle-precondition/idle-collection"
	if _, e := s.ruleIdle(a); e != nil {
		return nil, e
	}
	// The predecessor already passed ruleStable's actual collection bracket.
	// Later native counters cannot retroactively bracket an earlier cache read.
	// Freeze this original immutable selection; no current-generation fallback.
	baseline := prior
	s.stage = "rules-peer-denial-owned-idle-precondition/qualified-selection"
	if _, _, e := rulePage(baseline, generation(baseline)); e != nil || obj(baseline["section"])["latest_status"] != "ready" {
		return nil, errContract
	}
	s.stage = "rules-peer-denial-owned-idle-precondition/owned-core-pause"
	resume, e := s.pauseRuleCore(core)
	if e != nil {
		return nil, e
	}
	defer func() {
		if !resume() {
			err = errContract
		}
	}()
	s.stage = "rules-peer-denial-owned-idle-precondition/journal"
	journal, e := os.Lstat(ruleMark)
	if e != nil || journal.Mode().Perm() != 0600 || journal.Size() != 0 || fileRuleAuthority(journal) != [3]uint32{0, 0, 1} {
		return nil, errContract
	}
	s.stage = "rules-peer-denial-owned-idle-precondition/socket"
	socket, e := os.Lstat(ruleSocket)
	if e != nil || socket.Mode()&os.ModeSocket == 0 || socket.Mode().Perm() != 0660 || fileRuleAuthority(socket) != [3]uint32{0, 65534, 1} {
		return nil, errContract
	}
	s.stage = "rules-peer-denial-owned-idle-precondition/listener-descriptors"
	descriptors, ok := s.rulePeerListener(listener)
	if !ok {
		return nil, errContract
	}
	s.stage = "rules-peer-denial-owned-idle-precondition/reserved-identities"
	if !s.rulePeerClean() {
		return nil, errContract
	}
	check := func() bool {
		after, ok := s.rulePeerListener(listener)
		return ok && reflect.DeepEqual(descriptors, after) && rulePeerSameFile(ruleMark, journal) && rulePeerSameFile(ruleSocket, socket) && s.rulePeerClean() && s.ruleCoreState(core, true) && s.historyNoChildren(core)
	}
	for mode := 1; mode <= 3; mode++ {
		s.stage = rulePeerChecks[mode-1]
		data, ok := command(s.ctx, rulePeerProgram, strconv.Itoa(mode))
		if !ok || !validRulePeerProbe(data, mode) || !check() {
			return nil, errContract
		}
		s.report.RulePeerDenials = append(s.report.RulePeerDenials, RulePeerEvidence{"serial", mode, 32})
		s.pass(s.stage)
	}
	s.stage = rulePeerChecks[3]
	if failure := rulePeerMixed(s.ctx); failure != "" {
		s.stage += "/" + failure
		return nil, errContract
	}
	if !check() {
		s.stage += "/post-run-cleanup"
		return nil, errContract
	}
	for mode := 1; mode <= 3; mode++ {
		s.report.RulePeerDenials = append(s.report.RulePeerDenials, RulePeerEvidence{"mixed", mode, 32})
	}
	s.pass(s.stage)
	s.stage = rulePeerChecks[4]
	if !resume() || !s.ruleCoreState(core, false) {
		return nil, errContract
	}
	pinned, e := api(a, s.ctx, ruleResource+"?generation="+generation(baseline), 200)
	if e != nil || !rulePinnedWorkerFacts(baseline, pinned) || !s.ruleCompare(a, b, dir, pinned) || !s.rulePages(a, b, dir, pinned) {
		return nil, errContract
	}
	if waitHistoryPause(s.ctx, 1800*time.Millisecond) != nil {
		return nil, errContract
	}
	next, e = s.ruleStable(a, generation(baseline))
	if e != nil || !s.ruleCompare(a, b, dir, next) || !s.rulePages(a, b, dir, next) || !s.rulePeerClean() {
		return nil, errContract
	}
	s.pass(s.stage)
	return next, nil
}
