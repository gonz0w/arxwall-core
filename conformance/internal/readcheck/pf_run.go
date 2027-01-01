// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/url"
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

type pfDeniedPeer struct {
	mode, stage string
	identity    *syscall.Credential
}

type PFConfig struct {
	Core, Control, Console, Launcher string
	Disposable                       bool
	ResourcePilot                    bool
}

var pfUser = &syscall.Credential{Uid: 32767, Gid: 32767, Groups: []uint32{}}

// PFRequest is a fixed disposable seqpacket probe, not a general native runner.
func PFRequest(path, mode string) error {
	if mode == "held-idle-kill" {
		return pfHeldRequest(path)
	}
	if mode == "slow-idle-read" {
		return pfSlowRequest(path)
	}
	if mode == "concurrent-mixed" {
		return pfConcurrentRequest(path)
	}
	if strings.HasPrefix(mode, "malformed-") {
		return pfMalformedRequest(path, mode)
	}
	if mode == "wrong-primary-group" || mode == "wrong-supplementary-group" {
		return pfPeerRequest(path, mode)
	}
	if runtime.GOOS != "openbsd" || runtime.GOARCH != "amd64" || os.Getuid() != 32767 || os.Geteuid() != 32767 || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errContract
	}
	packet := []byte(`{"version":1,"operation":"pf-status"}`)
	var rights []byte
	var file *os.File
	want := "invalid-request"
	switch mode {
	case "idle":
		return pfIdle(path)
	case "passed-64-fds":
		return pfDescriptorRequest(path)
	case "ready":
		want = "ready"
	case "unknown-field":
		packet = []byte(`{"version":1,"operation":"pf-status","path":"/dev/pf"}`)
	case "duplicate":
		packet = []byte(`{"version":1,"version":1,"operation":"pf-status"}`)
	case "operation":
		packet = []byte(`{"version":1,"operation":"pfctl -d"}`)
	case "trailing":
		packet = append(packet, []byte(`{}`)...)
	case "oversized":
		packet = make([]byte, 1024)
	case "passed-fd":
		var e error
		file, e = os.Open(os.DevNull)
		if e != nil {
			return errContract
		}
		defer file.Close()
		rights = syscall.UnixRights(int(file.Fd()))
	default:
		return errContract
	}
	v, e := pfExchange(path, packet, rights)
	if e != nil || v["status"] != want {
		return errContract
	}
	if want == "ready" {
		f := obj(v["pf"])
		if f == nil {
			return errContract
		}
		if _, ok := f["enabled"].(bool); !ok {
			return errContract
		}
		n, ok := f["state_count"].(json.Number)
		if !ok || !decimal(string(n)) {
			return errContract
		}
	} else if v["pf"] != nil {
		return errContract
	}
	return nil
}
func pfExchange(path string, packet, rights []byte) (object, error) {
	c, e := net.DialTimeout("unixpacket", path, time.Second)
	if e != nil {
		return nil, errContract
	}
	defer c.Close()
	u := c.(*net.UnixConn)
	if u.SetDeadline(time.Now().Add(5*time.Second)) != nil {
		return nil, errContract
	}
	if len(packet) > 0 {
		if _, _, e = u.WriteMsgUnix(packet, rights, nil); e != nil {
			return nil, errContract
		}
	}
	data := make([]byte, 257)
	control := make([]byte, syscall.CmsgSpace(0))
	n, oob, flags, _, e := u.ReadMsgUnix(data, control)
	if e != nil || n > 256 || oob != 0 || flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 {
		return nil, errContract
	}
	return decode(data[:n])
}

type pfHelper struct {
	cmd  *exec.Cmd
	done chan error
}

func (h *pfHelper) stop() error {
	if h == nil {
		return nil
	}
	if h.cmd.Process.Signal(syscall.SIGTERM) != nil {
		return errContract
	}
	select {
	case e := <-h.done:
		var exit *exec.ExitError
		if !errors.As(e, &exit) {
			return errContract
		}
		status, ok := exit.Sys().(syscall.WaitStatus)
		if !ok || !status.Signaled() || status.Signal() != syscall.SIGTERM {
			return errContract
		}
		return nil
	case <-time.After(15 * time.Second):
		_ = syscall.Kill(-h.cmd.Process.Pid, syscall.SIGKILL)
		<-h.done
		return errContract
	}
}
func pfStartHelper(ctx context.Context, launcher, path string) (*pfHelper, error) {
	c := exec.CommandContext(ctx, launcher, "-test.run=^TestNativeServerChild$", "-helper-socket="+path)
	c.Env = cleanEnvironment()
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	c.Cancel = func() error { return syscall.Kill(-c.Process.Pid, syscall.SIGKILL) }
	c.WaitDelay = 2 * time.Second
	if c.Start() != nil {
		return nil, errContract
	}
	h := &pfHelper{c, make(chan error, 1)}
	go func() { h.done <- c.Wait() }()
	until := time.Now().Add(20 * time.Second)
	for time.Now().Before(until) && ctx.Err() == nil {
		v, e := pfExchange(path, nil, nil)
		if e == nil && v["status"] == "unauthorized" && v["pf"] == nil {
			return h, nil
		}
		select {
		case <-ctx.Done():
		case <-time.After(50 * time.Millisecond):
		}
	}
	_ = h.stop()
	return nil, errContract
}
func (s *suite) pfWait(a *client, old, state, status string) (object, error) {
	until := time.Now().Add(90 * time.Second)
	for time.Now().Before(until) && s.ctx.Err() == nil {
		v, e := api(a, s.ctx, "/api/v1/observations/current", 200)
		if e == nil && summary(v) && pfSection(v, "") && generation(v) != old && obj(v["observation"])["collecting"] == false && obj(v["pf"])["state"] == state && obj(v["pf"])["latest_status"] == status {
			return v, nil
		}
		select {
		case <-s.ctx.Done():
		case <-time.After(100 * time.Millisecond):
		}
	}
	return nil, errContract
}
func (s *suite) pfRefresh(a *client) bool {
	ctx, cancel := context.WithTimeout(s.ctx, 6*time.Second)
	defer cancel()
	return refreshObservation(ctx, a)
}
func (s *suite) pfCompare(a, b *client, dir string, v object) bool {
	stage := s.stage
	id := generation(v)
	path := "/api/v1/observations/current/pf?generation=" + url.QueryEscape(id)
	s.stage = stage + "/selected-api"
	r, e := a.get(s.ctx, path)
	if e != nil || r.status != 200 {
		s.stage += "/http-" + strconv.Itoa(r.status)
		return false
	}
	p, e := decode(r.body)
	if e != nil || !strings.HasPrefix(r.header.Get("Content-Type"), "application/json") || !pfSelectionUnchanged(v, p) {
		return false
	}
	s.stage = stage + "/selected-cli"
	c, e := s.cli(dir, strings.TrimPrefix(a.base, "http://"), true, "--generation", id, "pf")
	if e != nil || !pfSelectionUnchanged(p, c) {
		return false
	}
	s.stage = stage + "/selected-html"
	start := time.Now()
	r, e = b.get(s.ctx, "/access?generation="+url.QueryEscape(id))
	end := time.Now()
	if e != nil || r.status != 200 {
		s.stage += "/http-" + strconv.Itoa(r.status)
		return false
	}
	if !pfPageDuring(r, p, start, end, false) {
		return false
	}
	s.stage = stage
	return true
}
func (s *suite) pfStable(a, b *client, dir, old string) (object, error) {
	for i := 0; i < 5; i++ {
		raw, ok := command(s.ctx, "/sbin/pfctl", "-s", "info")
		before, valid := pfOracle(raw)
		if !ok || !valid || !s.pfRefresh(a) {
			return nil, errContract
		}
		v, e := s.pfWait(a, old, "ready", "ready")
		if e != nil || !s.pfCompare(a, b, dir, v) {
			return nil, errContract
		}
		raw, ok = command(s.ctx, "/sbin/pfctl", "-s", "info")
		after, valid := pfOracle(raw)
		if !ok || !valid {
			return nil, errContract
		}
		if before == after && before == pfValues(v) {
			return v, nil
		}
		old = generation(v)
	}
	return nil, errContract
}

// RunPF is an explicitly root-owned disposable controller. All product Core,
// Console, CLI and authorized helper probes run as UID/GID 32767. The two fixed
// wrong-UID group probes run as UID 32765; fixture ownership/start/stop and
// independent pfctl/fstat/ps reads require root here.
func RunPF(ctx context.Context, c PFConfig) (report Report, err error) {
	if !c.Disposable || runtime.GOOS != "openbsd" || runtime.GOARCH != "amd64" || os.Getuid() != 0 || os.Geteuid() != 0 || !executable(c.Core) || !executable(c.Control) || !executable(c.Console) || !executable(c.Launcher) {
		return report, errors.New("explicit root disposable PF candidates required")
	}
	budget := 8 * time.Minute
	if c.ResourcePilot {
		budget = 15 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	s := &suite{ctx: ctx, config: Config{Core: c.Core, Control: c.Control, Console: c.Console}, user: pfUser, report: Report{Version: 1, Kind: "independent-pf-resource-meter-held-session-kill-slow-client-sandbox-concurrent-malformed-peer-denial-freshness-descriptor-pressure-and-idle-composition-not-full-m1-acceptance", Profile: pressureProfile}, stage: "pf-fixture"}
	if c.ResourcePilot {
		s.report.Kind = resourcePilotKind
	}
	release, ok := command(ctx, "/sbin/sysctl", "-n", "kern.osrelease")
	if !ok || strings.TrimSpace(string(release)) != pressureRelease {
		return report, s.fail()
	}
	socketDir, e := os.MkdirTemp("/tmp", "arxwall-pf-socket-")
	if e != nil {
		return report, s.fail()
	}
	defer os.RemoveAll(socketDir)
	if os.Chown(socketDir, 0, 32767) != nil || os.Chmod(socketDir, 0710) != nil {
		return report, s.fail()
	}
	socket := filepath.Join(socketDir, "socket")
	dirs := []string{}
	for i := 0; i < 2; i++ {
		dir, e := os.MkdirTemp("/tmp", "arxwall-pf-state-")
		if e != nil {
			return report, s.fail()
		}
		dirs = append(dirs, dir)
		defer os.RemoveAll(dir)
		if os.Chown(dir, 32767, 32767) != nil || os.Chmod(dir, 0700) != nil {
			return report, s.fail()
		}
	}
	coreDir, consoleDir := dirs[0], dirs[1]
	for _, pair := range [][2]string{{c.Core, coreDir}, {c.Console, consoleDir}} {
		if _, ok := commandAs(ctx, pfUser, pair[0], "init", "--state-dir", pair[1]); !ok {
			return report, s.fail()
		}
	}
	coreToken, e := token(coreDir, "management.token")
	if e != nil {
		return report, s.fail()
	}
	consoleToken, e := token(consoleDir, "console.token")
	if e != nil || consoleToken == coreToken {
		return report, s.fail()
	}
	coreArgs := []string{"serve", "--development", "--state-dir", coreDir, "--listen", "127.0.0.1:0", "--pf-helper-socket", socket}
	core, e := startAs(ctx, pfUser, c.Core, "Development API listening on ", coreArgs...)
	if e != nil {
		return report, s.fail()
	}
	defer func() {
		if core != nil && core.stop() != nil {
			report = Report{}
			err = errors.New("PF Core cleanup failed")
		}
	}()
	a := newClient(core.endpoint, coreToken, false)
	a.secrets = append(a.secrets, consoleToken)
	s.stage = "pf-missing-api-cli-console"
	missing, e := s.pfWait(a, "", "missing", "native-error")
	if e != nil {
		return report, s.fail()
	}
	console, e := startAs(ctx, pfUser, c.Console, "Development Console listening on ", "serve", "--development", "--state-dir", consoleDir, "--core-state-dir", coreDir, "--core-endpoint", core.endpoint, "--listen", "127.0.0.1:0")
	if e != nil {
		return report, s.fail()
	}
	defer func() {
		if console != nil && console.stop() != nil {
			report = Report{}
			err = errors.New("PF Console cleanup failed")
		}
	}()
	b := newClient(console.endpoint, "", true)
	b.secrets = []string{coreToken, consoleToken}
	if _, e = s.login(b, consoleToken); e != nil || !s.pfCompare(a, b, coreDir, missing) {
		return report, s.fail()
	}
	s.pass(s.stage)
	s.stage = "pf-helper-authority-and-request-denial"
	helper, e := pfStartHelper(ctx, c.Launcher, socket)
	if e != nil {
		return report, s.fail()
	}
	defer func() {
		if helper != nil && helper.stop() != nil {
			report = Report{}
			err = errors.New("PF helper cleanup failed")
		}
	}()
	self, e := os.Executable()
	if e != nil {
		return report, s.fail()
	}
	for _, mode := range []string{"ready", "unknown-field", "duplicate", "operation", "trailing", "oversized", "passed-fd", "ready"} {
		if _, ok := commandAs(ctx, pfUser, self, "--helper-request", mode, "--socket", socket); !ok {
			return report, s.fail()
		}
	}
	s.pass(s.stage)
	s.stage = "pf-native-oracle-api-cli-console-and-cache"
	ready, e := s.pfStable(a, b, coreDir, generation(missing))
	if e != nil {
		return report, s.fail()
	}
	status, e := api(a, ctx, "/api/v1/status", 200)
	if e != nil || obj(status["implemented"])["pf"] != true {
		return report, s.fail()
	}
	for i := 0; i < 20; i++ {
		p, e := api(a, ctx, "/api/v1/observations/current/pf?generation="+url.QueryEscape(generation(ready)), 200)
		if e != nil || !pfSection(p, generation(ready)) || !reflect.DeepEqual(ready["pf"], p["pf"]) {
			return report, s.fail()
		}
	}
	// Native selector and auth checks remain mandatory with the helper attached.
	for _, q := range []string{"limit=1", "cursor=x", "extra=x", "generation=bad", "generation=" + url.QueryEscape(generation(ready)) + "&generation=" + url.QueryEscape(generation(ready))} {
		p, e := api(a, ctx, "/api/v1/observations/current/pf?"+q, 400)
		if e != nil || !apiFailure(p, "invalid_query") {
			return report, s.fail()
		}
	}
	unauth := newClient(core.endpoint, "", false)
	p, e := api(unauth, ctx, "/api/v1/observations/current/pf", 401)
	if e != nil || !apiFailure(p, "unauthorized") {
		return report, s.fail()
	}
	r, e := b.get(ctx, "/access?limit=1")
	if e != nil || r.status != 400 || strings.Contains(string(r.body), `aria-label="PF observation"`) {
		return report, s.fail()
	}
	s.pass(s.stage)
	s.stage = "owned-core-console-pf-resource-meter-identity-and-monotonic-snapshots"
	if !s.resourceSamples(core, console, helper) {
		return report, s.fail()
	}
	s.pass(s.stage)
	s.stage = "pf-helper-wrong-primary-group-peer-denial/native-baseline"
	baseline, e := s.pfDescriptorBaseline(helper)
	if e != nil {
		return report, s.fail()
	}
	s.stage = "pf-helper-kernel-sandbox-and-read-only-capability/initial"
	capability, ok := s.pfCapability(helper, baseline)
	if !ok || !s.pfSandboxNegative() {
		return report, s.fail()
	}
	peers := [2]pfDeniedPeer{
		{"wrong-primary-group", "pf-helper-wrong-primary-group-peer-denial", &syscall.Credential{Uid: 32765, Gid: 32767, Groups: []uint32{}}},
		{"wrong-supplementary-group", "pf-helper-wrong-supplementary-group-peer-denial", &syscall.Credential{Uid: 32765, Gid: 32765, Groups: []uint32{32767}}},
	}
	for _, peer := range peers {
		for i := 0; i < 16; i++ {
			s.stage = peer.stage + "/round-" + strconv.Itoa(i+1) + "/no-request-denial-and-closure"
			if diagnostic := pfPeerCommand(ctx, peer.identity, self, peer.mode, socket); diagnostic != "" {
				s.stage += "/" + diagnostic
				return report, s.fail()
			}
			s.stage = peer.stage + "/round-" + strconv.Itoa(i+1) + "/health-and-native-restoration"
			if out, ok := commandAs(ctx, pfUser, self, "--helper-request", "ready", "--socket", socket); !ok || len(out) != 0 || !s.pfDescriptorsRestored(helper, baseline) {
				return report, s.fail()
			}
		}
		s.stage = peer.stage
		if !s.pfCompare(a, b, coreDir, ready) {
			return report, s.fail()
		}
		s.pass(s.stage)
	}
	for _, mode := range pfMalformedModes {
		for round := 0; round < 4; round++ {
			s.stage = "pf-helper-malformed-request-denial-closure-and-restoration/" + mode + "/round-" + strconv.Itoa(round+1)
			if diagnostic := pfPeerCommand(ctx, pfUser, self, mode, socket); diagnostic != "" {
				s.stage += "/" + diagnostic
				return report, s.fail()
			}
			s.stage += "/health-and-native-restoration"
			if out, ok := commandAs(ctx, pfUser, self, "--helper-request", "ready", "--socket", socket); !ok || len(out) != 0 || !s.pfDescriptorsRestored(helper, baseline) {
				return report, s.fail()
			}
		}
	}
	s.stage = "pf-helper-malformed-request-denial-closure-and-restoration"
	if !s.pfCompare(a, b, coreDir, ready) {
		return report, s.fail()
	}
	s.pass(s.stage)

	for round := 0; round < 8; round++ {
		s.stage = "pf-helper-concurrent-mixed-requests-closure-and-restoration/round-" + strconv.Itoa(round+1)
		if diagnostic := pfPeerCommand(ctx, pfUser, self, "concurrent-mixed", socket); diagnostic != "" {
			s.stage += "/" + diagnostic
			return report, s.fail()
		}
		s.stage += "/health-and-native-restoration"
		if out, ok := commandAs(ctx, pfUser, self, "--helper-request", "ready", "--socket", socket); !ok || len(out) != 0 || !s.pfDescriptorsRestored(helper, baseline) {
			return report, s.fail()
		}
	}
	s.stage = "pf-helper-concurrent-mixed-requests-closure-and-restoration"
	if !s.pfCompare(a, b, coreDir, ready) {
		return report, s.fail()
	}
	s.pass(s.stage)
	for round := 0; round < 4; round++ {
		s.stage = "pf-helper-slow-idle-and-queued-read-closure-and-restoration/round-" + strconv.Itoa(round+1)
		if diagnostic := pfPeerCommand(ctx, pfUser, self, "slow-idle-read", socket); diagnostic != "" {
			s.stage += "/" + diagnostic
			return report, s.fail()
		}
		s.stage += "/health-and-native-restoration"
		if out, ok := commandAs(ctx, pfUser, self, "--helper-request", "ready", "--socket", socket); !ok || len(out) != 0 || !s.pfDescriptorsRestored(helper, baseline) {
			return report, s.fail()
		}
	}
	s.stage = "pf-helper-slow-idle-and-queued-read-closure-and-restoration"
	if !s.pfCompare(a, b, coreDir, ready) {
		return report, s.fail()
	}
	s.pass(s.stage)
	s.stage = "pf-successful-selection-ages-stale-with-immutable-facts"
	until := time.Now().Add(40 * time.Second)
	aged := false
	for time.Now().Before(until) {
		p, e := api(a, ctx, "/api/v1/observations/current/pf?generation="+url.QueryEscape(generation(ready)), 200)
		if e != nil || !pfSelectionUnchanged(ready, p) {
			return report, s.fail()
		}
		if obj(p["pf"])["state"] == "stale" && timeValue(obj(p["observation"])["as_of"]).Sub(timeValue(obj(p["pf"])["facts_completed"])) > 31*time.Second {
			aged = true
			break
		}
		if waitHistoryPause(ctx, 100*time.Millisecond) != nil {
			return report, s.fail()
		}
	}
	if !aged || !s.pfCompare(a, b, coreDir, ready) {
		return report, s.fail()
	}
	s.pass(s.stage)
	for i := 0; i < 16; i++ {
		s.stage = "pf-helper-repeated-descriptors-cleanup-and-pinned-facts/round-" + strconv.Itoa(i+1) + "/denial"
		if out, ok := commandAs(ctx, pfUser, self, "--helper-request", "passed-64-fds", "--socket", socket); !ok || len(out) != 0 {
			return report, s.fail()
		}
		s.stage = "pf-helper-repeated-descriptors-cleanup-and-pinned-facts/round-" + strconv.Itoa(i+1) + "/health-and-native-restoration"
		if out, ok := commandAs(ctx, pfUser, self, "--helper-request", "ready", "--socket", socket); !ok || len(out) != 0 || !s.pfDescriptorsRestored(helper, baseline) {
			return report, s.fail()
		}
	}
	s.stage = "pf-helper-repeated-descriptors-cleanup-and-pinned-facts"
	if !s.pfCompare(a, b, coreDir, ready) {
		return report, s.fail()
	}
	s.pass(s.stage)
	s.stage = "pf-helper-authorized-idle-deadline-cleanup-and-pinned-facts"
	if out, ok := commandAs(ctx, pfUser, self, "--helper-request", "idle", "--socket", socket); !ok || len(out) != 0 {
		return report, s.fail()
	}
	if _, ok := commandAs(ctx, pfUser, self, "--helper-request", "ready", "--socket", socket); !ok || !s.pfDescriptorsRestored(helper, baseline) || !s.pfCompare(a, b, coreDir, ready) {
		return report, s.fail()
	}
	// Pressure spans a periodic interval. Re-anchor the following outage to a
	// fresh completed native/public read, while the original selection above
	// remains independently checked as immutable.
	s.stage = "pf-helper-authorized-idle-deadline-cleanup-and-pinned-facts/native-reanchor"
	ready, e = s.pfStable(a, b, coreDir, generation(ready))
	if e != nil {
		return report, s.fail()
	}
	s.stage = "pf-helper-authorized-idle-deadline-cleanup-and-pinned-facts"
	s.pass(s.stage)
	s.stage = "pf-helper-kernel-sandbox-and-read-only-capability"
	afterCapability, ok := s.pfCapability(helper, baseline)
	if !ok || afterCapability != capability || !s.pfCompare(a, b, coreDir, ready) {
		return report, s.fail()
	}
	s.pass(s.stage)
	s.stage = "pf-helper-accepted-idle-sigkill-no-fact-eof-and-reaping"
	killed, passed := s.pfKillHeld(helper, self, socket, baseline)
	if killed {
		helper = nil
	}
	if !killed || !passed {
		return report, s.fail()
	}
	s.pass(s.stage)
	s.stage = "pf-helper-outage-retains-stale-facts"
	if !s.pfRefresh(a) {
		return report, s.fail()
	}
	stale, e := s.pfWait(a, generation(ready), "stale", "native-error")
	if e != nil || !s.pfCompare(a, b, coreDir, stale) || obj(stale["os"])["state"] != "ready" {
		return report, s.fail()
	}
	for _, key := range []string{"facts", "facts_started", "facts_completed"} {
		if !reflect.DeepEqual(obj(stale["pf"])[key], obj(ready["pf"])[key]) {
			return report, s.fail()
		}
	}
	if !s.pfCompare(a, b, coreDir, ready) {
		return report, s.fail()
	}
	s.pass(s.stage)
	s.stage = "pf-helper-restart-recovers-same-core"
	if os.Remove(socket) != nil {
		return report, s.fail()
	}
	helper, e = pfStartHelper(ctx, c.Launcher, socket)
	if e != nil {
		return report, s.fail()
	}
	recovered, e := s.pfStable(a, b, coreDir, generation(stale))
	if e != nil || !s.pfCompare(a, b, coreDir, stale) {
		return report, s.fail()
	}
	restartBaseline, e := s.pfDescriptorBaseline(helper)
	if e != nil {
		return report, s.fail()
	}
	if _, ok := s.pfCapability(helper, restartBaseline); !ok {
		return report, s.fail()
	}
	s.pass(s.stage)
	s.stage = "pf-restart-expires-selection"
	oldID := generation(recovered)
	if core.stop() != nil {
		return report, s.fail()
	}
	core = nil
	// Reuse the same listener address so the already-running Console can recover.
	coreArgs[5] = strings.TrimPrefix(a.base, "http://")
	core, e = startAs(ctx, pfUser, c.Core, "Development API listening on ", coreArgs...)
	if e != nil {
		return report, s.fail()
	}
	if _, e = s.pfWait(a, "", "ready", "ready"); e != nil {
		return report, s.fail()
	}
	p, e = api(a, ctx, "/api/v1/observations/current/pf?generation="+url.QueryEscape(oldID), 410)
	if e != nil || !apiFailure(p, "generation_expired") {
		return report, s.fail()
	}
	p, e = s.cli(coreDir, core.endpoint, false, "--generation", oldID, "pf")
	if e != nil || !apiFailure(p, "generation_expired") {
		return report, s.fail()
	}
	r, e = b.get(ctx, "/access?generation="+url.QueryEscape(oldID))
	if e != nil || r.status != 410 || htmlGeneration(r.body) != "" || strings.Contains(string(r.body), `aria-label="PF observation"`) {
		return report, s.fail()
	}
	s.pass(s.stage)
	s.stage = "pf-helper-sustained-mixed-denials-refresh-and-pinned-reads"
	initial, ok := s.pfCapability(helper, restartBaseline)
	if !ok || !s.pfMixed(a, helper, self, socket, restartBaseline, peers) {
		return report, s.fail()
	}
	final, ok := s.pfCapability(helper, restartBaseline)
	if !ok || final != initial {
		return report, s.fail()
	}
	s.pass(s.stage)
	s.stage = "pf-owned-process-and-listener-shutdown"
	// Keep the long experiment outside the finite pinned-pressure sequence.
	// Its current owned handles include the restarts already qualified above.
	if c.ResourcePilot {
		if !s.resourcePilot(a, b, coreDir, consoleToken, core, console, helper) {
			return report, s.fail()
		}
		s.stage = "pf-owned-process-and-listener-shutdown"
	}
	if console.stop() != nil {
		return report, s.fail()
	}
	console = nil
	if core.stop() != nil {
		return report, s.fail()
	}
	core = nil
	if helper.stop() != nil {
		return report, s.fail()
	}
	helper = nil
	if conn, e := net.DialTimeout("unixpacket", socket, time.Second); e == nil {
		conn.Close()
		return report, s.fail()
	}
	s.pass(s.stage)
	return s.report, nil
}
