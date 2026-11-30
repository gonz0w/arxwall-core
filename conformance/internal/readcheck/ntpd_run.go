// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const ntpdKind = "independent-native-ntpd-admission-and-consumer-composition-not-full-m1"
const ntpdSocket = "/var/run/arxwall-ntpd-status/read.sock"
const ntpdReader = "/usr/libexec/arxwall-ntpd-status"
const ntpdKernel = "/home/arxwall-ntpd-consumers/kernel-oracle"

var ntpdStages = []string{
	"real-reader-profile-api-cli-console-and-unknown-service-health",
	"concurrent-immutable-pinned-reads",
	"paused-reader-timeout-retains-original-stale-facts",
	"resumed-reader-fresh-same-core",
	"killed-reader-stale-and-retained-interlock-refusal",
	"explicit-reconciled-reader-restart-same-core",
	"core-restart-with-dead-reader-unknown-and-old-generation-expiry",
	"restored-reader-fresh-after-empty-cache",
	"owned-products-listeners-endpoint-and-state-cleanup",
}

type NTPDReport struct {
	Admission *NTPDAdmissionEvidence `json:"admission"`
	Report
	NativeResult string `json:"native_result"`
	CachedReads  int    `json:"cached_reads"`
}

// ntpdOwned is solely a disposable supervisor. Products never launch helpers.
type ntpdOwned struct {
	cmd    *exec.Cmd
	done   chan struct{}
	err    error
	socket os.FileInfo
}

func (h *ntpdOwned) reap() {
	if h == nil {
		return
	}
	select {
	case <-h.done:
		return
	default:
	}
	_ = h.cmd.Process.Kill()
	<-h.done
}
func ntpdCensus(ctx context.Context, count, pid int) bool {
	data, ok := command(ctx, ntpdKernel, "census")
	v, e := decode(data)
	return ok && e == nil && v["version"] == json.Number("1") && v["count"] == json.Number(strconv.Itoa(count)) && v["only_pid"] == json.Number(strconv.Itoa(pid))
}
func ntpdProfile(v object) bool {
	ids, ok := v["ids"].([]any)
	if !ok || len(ids) != 6 {
		return false
	}
	for _, id := range ids {
		if id != json.Number("32764") {
			return false
		}
	}
	return v["version"] == json.Number("1") && v["kind"] == "independent-ntpd-kernel-profile" && v["group_count"] == json.Number("0") && v["pledged"] == true && v["unknown_promises"] == false && v["unveil_active"] == true && v["unveil_locked"] == true && v["live"] == true && reflect.DeepEqual(v["promises"], []any{"stdio", "unix"})
}
func ntpdEndpoint(info os.FileInfo) bool {
	if info == nil {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.Mode()&os.ModeSocket != 0 && info.Mode().Perm() == 0660 && st.Uid == 0 && st.Gid == 65534 && st.Nlink == 1
}
func ntpdReconcile(before os.FileInfo) bool {
	after, e := os.Lstat(ntpdSocket)
	if e != nil || !ntpdEndpoint(before) || !ntpdEndpoint(after) {
		return false
	}
	a, b := before.Sys().(*syscall.Stat_t), after.Sys().(*syscall.Stat_t)
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && os.Remove(ntpdSocket) == nil
}
func ntpdLaunch(ctx context.Context) (*ntpdOwned, error) {
	if !ntpdCensus(ctx, 0, 0) {
		return nil, errContract
	}
	c := exec.CommandContext(ctx, ntpdReader)
	c.Env = cleanEnvironment()
	c.Stdout = io.Discard
	c.Stderr = io.Discard
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	c.Cancel = func() error { return syscall.Kill(-c.Process.Pid, syscall.SIGKILL) }
	c.WaitDelay = 2 * time.Second
	if c.Start() != nil {
		return nil, errContract
	}
	h := &ntpdOwned{cmd: c, done: make(chan struct{})}
	go func() { h.err = c.Wait(); close(h.done) }()
	success := false
	defer func() {
		if !success {
			h.reap()
		}
	}()
	until := time.Now().Add(10 * time.Second)
	for time.Now().Before(until) && ctx.Err() == nil {
		select {
		case <-h.done:
			return nil, errContract
		default:
		}
		info, e := os.Lstat(ntpdSocket)
		if e == nil && ntpdEndpoint(info) {
			data, ok := command(ctx, ntpdKernel, strconv.Itoa(c.Process.Pid))
			v, e := decode(data)
			if ok && e == nil && ntpdProfile(v) && ntpdCensus(ctx, 1, c.Process.Pid) {
				h.socket = info
				success = true
				return h, nil
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	return nil, errContract
}
func namedResult(v object) string {
	rows, ok := v["checks"].([]any)
	if !ok || len(rows) != 1 {
		return ""
	}
	return text(obj(rows[0])["result"])
}
func sameNamedImmutable(a, b object) bool {
	if generation(a) != generation(b) || !reflect.DeepEqual(a["checks"], b["checks"]) || a["scope"] != b["scope"] {
		return false
	}
	for _, key := range []string{"latest_status", "count", "attempt_started", "attempt_completed", "facts_started", "facts_completed"} {
		if !reflect.DeepEqual(obj(a["section"])[key], obj(b["section"])[key]) {
			return false
		}
	}
	return true
}
func ntpdStale(a, b object, status string) bool {
	x, y := obj(a["section"]), obj(b["section"])
	return namedReport(a, "") && namedReport(b, "") && generation(a) != generation(b) && y["state"] == "stale" && y["latest_status"] == status && y["count"] == json.Number("1") && x["facts_started"] == y["facts_started"] && x["facts_completed"] == y["facts_completed"] && namedResult(a) == namedResult(b) && timeValue(y["attempt_started"]).After(timeValue(x["attempt_completed"]))
}
func (s *suite) ntpdRead(a *client) (object, error) {
	until := time.Now().Add(40 * time.Second)
	for time.Now().Before(until) && s.ctx.Err() == nil {
		r, e := a.get(s.ctx, namedResource)
		if e != nil {
			return nil, e
		}
		v, e := decode(r.body)
		if e != nil {
			return nil, e
		}
		if r.status == 200 && namedReport(v, "") {
			return v, nil
		}
		if r.status != 503 || obj(v["error"])["code"] != "observation_pending" {
			return nil, errContract
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil, errContract
}
func (s *suite) ntpdIdle(a *client) (object, error) {
	until := time.Now().Add(35 * time.Second)
	for time.Now().Before(until) && s.ctx.Err() == nil {
		v, e := s.ntpdRead(a)
		if e != nil {
			return nil, e
		}
		if obj(v["observation"])["collecting"] == false {
			return v, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil, errContract
}
func (s *suite) ntpdRefresh(a *client) (object, error) {
	baseline, e := s.ntpdRead(a)
	if e != nil {
		return nil, e
	}
	trigger := time.Now().UTC()
	// A finite pressure cohort can exhaust the public limiter. Reuse the
	// bounded typed scheduling pace; never replay a cohort or native request.
	refreshCtx, cancel := context.WithTimeout(s.ctx, 6*time.Second)
	accepted := refreshObservation(refreshCtx, a)
	cancel()
	if !accepted {
		return nil, errContract
	}
	until := time.Now().Add(40 * time.Second)
	for time.Now().Before(until) && s.ctx.Err() == nil {
		v, e := s.ntpdRead(a)
		if e != nil {
			return nil, e
		}
		if generation(v) != generation(baseline) && !timeValue(obj(v["section"])["attempt_started"]).Before(trigger) {
			return v, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil, errContract
}
func (s *suite) ntpdParity(a, b *client, dir string, v object) bool {
	id := generation(v)
	pinned, e := api(a, s.ctx, namedResource+"?generation="+id, 200)
	cli, e2 := s.cli(dir, strings.TrimPrefix(a.base, "http://"), true, "--generation", id, "service-checks")
	if e != nil || e2 != nil || !namedReport(pinned, id) || !namedReport(cli, id) || !sameNamedImmutable(v, pinned) || !sameNamedImmutable(v, cli) {
		s.stage += "/pinned-api-cli"
		return false
	}
	// Each request computes freshness at read time. Assert each associated interval
	// and current freshness independently, rather than requiring identical as_of.
	for _, fragment := range []bool{false, true} {
		fresh, e := api(a, s.ctx, namedResource+"?generation="+id, 200)
		if e != nil {
			return false
		}
		var r response
		if fragment {
			r, e = b.fragment(s.ctx, namedPage+"?generation="+id)
		} else {
			r, e = b.get(s.ctx, namedPage+"?generation="+id)
		}
		if e != nil || r.status != 200 || !namedHTML(r.body, fresh) || fragment && r.header.Get("X-Arxwall-Fragment") != "workspace" {
			s.stage += "/console-full-fragment"
			return false
		}
	}
	return true
}

// RunNTPDComposition requires root only as the owned VM fixture supervisor. Core,
// CLI and Console run at 65534 with no groups; the production reader drops itself.
// No arbitrary helper/native endpoint or lifecycle command is accepted.
func RunNTPDComposition(ctx context.Context, c Config) (NTPDReport, error) {
	return runNTPDComposition(ctx, c, nil)
}

// checkpoint belongs only to the disposable forwarding controller. A nil hook
// keeps standalone execution unchanged; hooks never enter product processes.
func runNTPDComposition(ctx context.Context, c Config, checkpoint func(context.Context, string) error) (report NTPDReport, err error) {
	if !c.Disposable || !c.Native || runtime.GOOS != "openbsd" || runtime.GOARCH != "amd64" || os.Getuid() != 0 || os.Geteuid() != 0 || !executable(c.Core) || !executable(c.Control) || !executable(c.Console) {
		return report, errors.New("explicit owned native disposable candidates required")
	}
	release, ok := command(ctx, "/sbin/sysctl", "-n", "kern.osrelease")
	if !ok || strings.TrimSpace(string(release)) != "7.9" {
		return report, errContract
	}
	ctx, cancel := context.WithTimeout(ctx, 7*time.Minute)
	defer cancel()
	s := &suite{ctx: ctx, config: c, user: &syscall.Credential{Uid: 65534, Gid: 65534, Groups: []uint32{}}, report: Report{Version: 1, Kind: ntpdKind, Profile: "openbsd-7.9-amd64"}, stage: ntpdStages[0]}
	defer func() { report.Report = s.report }()
	dir, e := os.MkdirTemp("", "arxwall-ntpd-consumers-")
	if e != nil {
		return report, s.fail()
	}
	defer os.RemoveAll(dir)
	if os.Chown(dir, 65534, 65534) != nil {
		return report, s.fail()
	}
	coreDir, consoleDir := filepath.Join(dir, "core"), filepath.Join(dir, "console")
	for _, pair := range [][2]string{{c.Core, coreDir}, {c.Console, consoleDir}} {
		if os.Mkdir(pair[1], 0700) != nil || os.Chown(pair[1], 65534, 65534) != nil {
			return report, s.fail()
		}
		if _, ok := commandAs(ctx, s.user, pair[0], "init", "--state-dir", pair[1]); !ok {
			return report, s.fail()
		}
	}
	coreToken, e := token(coreDir, "management.token")
	browserToken, e2 := token(consoleDir, "console.token")
	if e != nil || e2 != nil || coreToken == browserToken {
		return report, s.fail()
	}
	h, e := ntpdLaunch(ctx)
	if e != nil {
		return report, s.fail()
	}
	defer func() { h.reap() }()
	report.Admission = &NTPDAdmissionEvidence{}
	if e = s.ntpdAdmission(&h, report.Admission); e != nil {
		return report, e
	}
	s.stage = ntpdStages[0]
	core, e := startAs(ctx, s.user, c.Core, "Development API listening on ", "serve", "--development", "--state-dir", coreDir, "--listen", "127.0.0.1:0", "--ntpd-status")
	if e != nil {
		return report, s.fail()
	}
	defer func() {
		if core != nil {
			core.kill()
		}
	}()
	a := newClient(core.endpoint, coreToken, false)
	first, e := s.ntpdRead(a)
	if e != nil || obj(first["section"])["state"] != "ready" || namedResult(first) == "unknown" {
		return report, s.fail()
	}
	report.NativeResult = namedResult(first)
	console, e := startAs(ctx, s.user, c.Console, "Development Console listening on ", "serve", "--development", "--state-dir", consoleDir, "--core-state-dir", coreDir, "--core-endpoint", core.endpoint, "--listen", "127.0.0.1:0")
	if e != nil {
		return report, s.fail()
	}
	defer console.kill()
	b := newClient(console.endpoint, "", true)
	b.secrets = []string{coreToken, browserToken}
	if _, e = s.login(b, browserToken); e != nil || !s.ntpdParity(a, b, coreDir, first) {
		return report, s.fail()
	}
	passive, e := api(a, ctx, serviceResource+"?generation="+generation(first), 200)
	if _, ok := services(passive, generation(first)); e != nil || !ok {
		return report, s.fail()
	}
	for _, secret := range []string{"", browserToken, "invalid"} {
		r, e := newClient(core.endpoint, secret, false).get(ctx, namedResource)
		if e != nil || r.status != 401 {
			return report, s.fail()
		}
	}
	r, e := a.get(ctx, namedResource+"?target=ntpd")
	if e != nil || r.status != 400 {
		return report, s.fail()
	}
	s.pass(s.stage)
	s.stage = ntpdStages[1]
	// Concurrent authenticated requests must all retain the selected generation.
	results := make(chan bool, 8)
	for range 8 {
		go func() {
			good := true
			for range 8 {
				v, e := api(a, ctx, namedResource+"?generation="+generation(first), 200)
				if e != nil || !namedReport(v, generation(first)) || !sameNamedImmutable(first, v) {
					good = false
				}
			}
			results <- good
		}()
	}
	allReads := true
	for range 8 {
		if !<-results {
			allReads = false
		}
	}
	if !allReads {
		return report, s.fail()
	}
	report.CachedReads = 64
	s.pass(s.stage)
	s.stage = ntpdAdmissionStages[4]
	report.Admission.Cohort, e = ntpdAdmissionCohort(ctx, a, first, ntpdRequestRefusal)
	if e != nil {
		return report, s.fail()
	}
	if _, e = s.ntpdIdle(a); e != nil {
		return report, s.fail()
	}
	// The cohort intentionally consumes refresh tokens. This is a new scheduled
	// readiness collection after fixed refill time, never a replay of the cohort.
	time.Sleep(3500 * time.Millisecond)
	afterCohort, e := s.ntpdRefresh(a)
	if e != nil || obj(afterCohort["section"])["state"] != "ready" || namedResult(afterCohort) != report.NativeResult || !s.ntpdParity(a, b, coreDir, afterCohort) {
		return report, s.fail()
	}
	if _, e = s.ntpdAdmissionSnapshot(h); e != nil {
		return report, s.fail()
	}
	s.pass(s.stage)
	if checkpoint != nil {
		if e = checkpoint(ctx, "ready"); e != nil {
			return report, e
		}
	}
	s.stage = ntpdStages[2]
	before, e := s.ntpdIdle(a)
	if e != nil || obj(before["section"])["latest_status"] != "ready" || h.cmd.Process.Signal(syscall.SIGSTOP) != nil {
		return report, s.fail()
	}
	timed, e := s.ntpdRefresh(a)
	if e != nil || !ntpdStale(before, timed, "timeout") || !s.ntpdParity(a, b, coreDir, timed) {
		return report, s.fail()
	}
	// Historical successful generation keeps its own original intervals/status.
	old, e := api(a, ctx, namedResource+"?generation="+generation(before), 200)
	if e != nil || !sameNamedImmutable(before, old) {
		return report, s.fail()
	}
	s.pass(s.stage)
	s.stage = ntpdStages[3]
	if h.cmd.Process.Signal(syscall.SIGCONT) != nil {
		return report, s.fail()
	}
	time.Sleep(2 * time.Second) // Expire the abandoned client deadline, never retry its request.
	recovered, e := s.ntpdRefresh(a)
	if e != nil || !ntpdRecovered(timed, recovered) || !s.ntpdParity(a, b, coreDir, recovered) {
		return report, s.fail()
	}
	s.pass(s.stage)
	s.stage = ntpdStages[4]
	before, e = s.ntpdIdle(a)
	if e != nil || obj(before["section"])["latest_status"] != "ready" {
		return report, s.fail()
	}
	// Witness the same live dropped reader immediately before signaling its
	// owned handle. Cleanup alone cannot establish that SIGKILL was injected.
	if _, e = s.ntpdAdmissionSnapshot(h); e != nil || h.cmd.Process.Kill() != nil {
		return report, s.fail()
	}
	select {
	case <-h.done:
	case <-ctx.Done():
		return report, s.fail()
	}
	exit, ok := h.err.(*exec.ExitError)
	if !ok {
		return report, s.fail()
	}
	status, ok := exit.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		return report, s.fail()
	}
	lost, e := s.ntpdRefresh(a)
	if e != nil || !ntpdCensus(ctx, 0, 0) || !ntpdStale(before, lost, "native-error") || !s.ntpdParity(a, b, coreDir, lost) {
		return report, s.fail()
	}
	// A new process cannot silently remove the retained endpoint.
	out, ok := command(ctx, ntpdReader)
	if ok || len(out) != 0 || !ntpdCensus(ctx, 0, 0) {
		return report, s.fail()
	}
	s.pass(s.stage)
	if checkpoint != nil {
		if e = checkpoint(ctx, "killed"); e != nil {
			return report, e
		}
	}
	s.stage = ntpdStages[5]
	if !ntpdReconcile(h.socket) {
		return report, s.fail()
	}
	h, e = ntpdLaunch(ctx)
	if e != nil {
		return report, s.fail()
	}
	recovered, e = s.ntpdRefresh(a)
	if e != nil || !ntpdRecovered(lost, recovered) || !s.ntpdParity(a, b, coreDir, recovered) {
		return report, s.fail()
	}
	s.pass(s.stage)
	if checkpoint != nil {
		if e = checkpoint(ctx, "recovered"); e != nil {
			return report, e
		}
		// Traffic streams may outlive the eight-generation retention window.
		// Select and prove a new ready generation immediately before Core restart,
		// so the expiry check cannot pass on an already evicted selection.
		recovered, e = s.ntpdRefresh(a)
		if e != nil || !ntpdRecovered(lost, recovered) || !s.ntpdParity(a, b, coreDir, recovered) {
			return report, s.fail()
		}
	}
	s.stage = ntpdStages[6]
	selected := generation(recovered)
	address := core.endpoint
	if core.stop() != nil {
		return report, s.fail()
	}
	r, e = b.fragment(ctx, namedPage)
	if e != nil || r.status != 502 || !namedFailureHTML(r.body, "connection_unavailable") {
		return report, s.fail()
	}
	h.reap()
	core, e = startAs(ctx, s.user, c.Core, "Development API listening on ", "serve", "--development", "--state-dir", coreDir, "--listen", address, "--ntpd-status")
	if e != nil {
		return report, s.fail()
	}
	unknown, e := s.ntpdRead(a)
	if e != nil || obj(unknown["section"])["state"] != "missing" || obj(unknown["section"])["latest_status"] != "native-error" || namedResult(unknown) != "unknown" || generation(unknown) == selected || !s.ntpdParity(a, b, coreDir, unknown) {
		return report, s.fail()
	}
	expired, e := api(a, ctx, namedResource+"?generation="+selected, 410)
	cli, e2 := s.cli(coreDir, strings.TrimPrefix(a.base, "http://"), false, "--generation", selected, "service-checks")
	if e != nil || e2 != nil || obj(expired["error"])["code"] != "generation_expired" || !reflect.DeepEqual(expired, cli) {
		return report, s.fail()
	}
	for _, fragment := range []bool{false, true} {
		if fragment {
			r, e = b.fragment(ctx, namedPage+"?generation="+selected)
		} else {
			r, e = b.get(ctx, namedPage+"?generation="+selected)
		}
		if e != nil || r.status != 410 || !namedFailureHTML(r.body, "generation_expired") {
			return report, s.fail()
		}
	}
	s.pass(s.stage)
	s.stage = ntpdStages[7]
	if !ntpdCensus(ctx, 0, 0) || !ntpdReconcile(h.socket) {
		return report, s.fail()
	}
	h, e = ntpdLaunch(ctx)
	if e != nil {
		return report, s.fail()
	}
	restored, e := s.ntpdRefresh(a)
	if e != nil || !ntpdRecovered(unknown, restored) || namedResult(restored) != report.NativeResult || !s.ntpdParity(a, b, coreDir, restored) {
		return report, s.fail()
	}
	s.pass(s.stage)
	s.stage = ntpdStages[8]
	if console.stop() != nil || core.stop() != nil {
		return report, s.fail()
	}
	h.reap()
	if !ntpdCensus(ctx, 0, 0) || !ntpdReconcile(h.socket) || os.RemoveAll(dir) != nil {
		return report, s.fail()
	}
	if _, e = os.Lstat(dir); !os.IsNotExist(e) {
		return report, s.fail()
	}
	s.pass(s.stage)
	return report, nil
}
func ntpdRecovered(before, after object) bool {
	s := obj(after["section"])
	return namedReport(after, "") && generation(before) != generation(after) && s["state"] == "ready" && s["latest_status"] == "ready" && namedResult(after) != "unknown" && (namedResult(before) == "unknown" || namedResult(before) == namedResult(after)) && timeValue(s["facts_started"]).After(timeValue(obj(before["section"])["attempt_completed"]))
}
