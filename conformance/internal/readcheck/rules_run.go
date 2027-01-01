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
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type RuleConfig struct {
	Core, Control, Console string
	Disposable             bool
}

var ruleUser = &syscall.Credential{Uid: 65534, Gid: 65534, Groups: []uint32{}}

const ruleResource = "/api/v1/observations/current/pf-rules"
const ruleSocket = "/home/arxwall-listener-socket/read.sock"
const ruleMark = "/home/arxwall-listener-state/dispatch.state"
const ruleImage = "/home/arxwall-listener-bin/arxwall-rule-read"
const ruleLauncher = "/home/arxwall-listener-fixtures/listener"

func ruleJournal(want string) bool {
	data, e := os.ReadFile(ruleMark)
	return e == nil && string(data) == want
}

func ruleRestartRefused(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, ruleLauncher)
	c.Env = cleanEnvironment()
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	c.Cancel = func() error { return syscall.Kill(-c.Process.Pid, syscall.SIGKILL) }
	c.WaitDelay = 2 * time.Second
	out, diagnostic := &limitBuffer{limit: 256}, &limitBuffer{limit: 256}
	c.Stdout, c.Stderr = out, diagnostic
	var exit *exec.ExitError
	return errors.As(c.Run(), &exit) && exit.ExitCode() == 70 && ctx.Err() == nil && len(out.data) == 0 && len(diagnostic.data) == 0
}

type ruleListener struct {
	cmd  *exec.Cmd
	done chan error
}

func startRuleListener(ctx context.Context) (*ruleListener, error) {
	c := exec.CommandContext(ctx, ruleLauncher)
	c.Env = cleanEnvironment()
	c.Stderr = nil
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	c.Cancel = func() error { return syscall.Kill(-c.Process.Pid, syscall.SIGKILL) }
	c.WaitDelay = 2 * time.Second
	if c.Start() != nil {
		return nil, errContract
	}
	p := &ruleListener{c, make(chan error, 1)}
	go func() { p.done <- c.Wait() }()
	until := time.Now().Add(10 * time.Second)
	for time.Now().Before(until) && ctx.Err() == nil {
		f, e := os.Lstat(ruleSocket)
		if e == nil && f.Mode()&os.ModeSocket != 0 && f.Mode().Perm() == 0660 {
			return p, nil
		}
		select {
		case <-ctx.Done():
		case <-time.After(20 * time.Millisecond):
		}
	}
	_ = p.stop()
	return nil, errContract
}
func (p *ruleListener) stop() error {
	if p.cmd.Process.Signal(syscall.SIGTERM) != nil {
		return errContract
	}
	select {
	case e := <-p.done:
		return e
	case <-time.After(15 * time.Second):
		_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
		<-p.done
		return errContract
	}
}
func (s *suite) ruleWait(a *client, old, state, status string) (object, error) {
	until := time.Now().Add(90 * time.Second)
	for time.Now().Before(until) && s.ctx.Err() == nil {
		v, e := api(a, s.ctx, "/api/v1/observations/current", 200)
		if e == nil && summary(v) && generation(v) != old && obj(v["observation"])["collecting"] == false {
			r := obj(v["pf_rules"])
			page := object{"observation": v["observation"], "section": r, "scope": r["scope"], "scanned": r["scanned"]}
			if ruleMetadata(page, generation(v)) && r["state"] == state && r["latest_status"] == status {
				return v, nil
			}
		}
		select {
		case <-s.ctx.Done():
		case <-time.After(100 * time.Millisecond):
		}
	}
	return nil, errContract
}
func sameRuleRead(a, b object) bool {
	if generation(a) != generation(b) {
		return false
	}
	for _, key := range []string{"section", "scope", "scanned", "page"} {
		if !reflect.DeepEqual(a[key], b[key]) {
			return false
		}
	}
	return true
}
func (s *suite) ruleCompare(a, b *client, dir string, v object) bool {
	id := generation(v)
	offset, limit := obj(v["page"])["offset"], obj(v["page"])["limit"]
	if offset != json.Number("0") {
		return false
	}
	args := []string{"--generation", id, "--limit", string(limit.(json.Number)), "pf-rules"}
	c, e := s.cli(dir, strings.TrimPrefix(a.base, "http://"), true, args...)
	if e != nil || !sameRuleRead(v, c) {
		s.stage += "/selected-cli"
		return false
	}
	path := "/access/rules?generation=" + url.QueryEscape(id) + "&limit=" + string(limit.(json.Number))
	r, e := b.get(s.ctx, path)
	part, e2 := b.fragment(s.ctx, path)
	if e != nil || r.status != 200 || !ruleHTML(r.body, v) {
		s.stage += "/selected-full-html"
		return false
	}
	if e2 != nil || part.status != 200 || part.header.Get("X-Arxwall-Fragment") != "workspace" || !ruleHTML(part.body, v) {
		s.stage += "/selected-fragment-html"
		return false
	}
	if !ruleWorkspaceParity(r.body, part.body) {
		s.stage += "/selected-workspace-parity"
		return false
	}
	return true
}
func (s *suite) ruleOracle() ([]object, error) {
	out := []object{}
	for i, label := range []string{"echo traffic", "same label", "same label"} {
		data, ok := command(s.ctx, "/sbin/pfctl", "-R", strconv.Itoa(i+1), "-s", "labels")
		row, valid := ruleOracleText(data, i+1)
		if !ok || !valid || row["label"] != label {
			s.stage += "/numbered-native-text"
			return nil, errContract
		}
		out = append(out, row)
	}
	return out, nil
}
func (s *suite) ruleStable(a *client, old string) (object, error) {
	for i := 0; i < 4; i++ {
		before, e := s.ruleOracle()
		if e != nil {
			return nil, errContract
		}
		if !s.pfRefresh(a) {
			s.stage += "/explicit-refresh"
			return nil, errContract
		}
		v, e := s.ruleWait(a, old, "ready", "ready")
		if e != nil {
			s.stage += "/wait-ready"
			return nil, errContract
		}
		p, e := api(a, s.ctx, ruleResource+"?generation="+url.QueryEscape(generation(v)), 200)
		if e != nil {
			s.stage += "/selected-api"
			return nil, errContract
		}
		actual, _, e := rulePage(p, generation(v))
		after, e2 := s.ruleOracle()
		if e == nil && e2 == nil && ruleBracket(before, actual, after) && p["scanned"] == json.Number("5") && obj(p["page"])["total"] == json.Number("3") {
			return p, nil
		}
		old = generation(v)
	}
	s.stage += "/stable-counter-bracket"
	return nil, errContract
}

// drainRuleSelection captures the last facts collected by the healthy listener.
// Reading an earlier generation leaves a window for a valid periodic refresh.
func (s *suite) drainRuleSelection(a *client, listener **ruleListener, previous object) (object, error) {
	group := s.stage
	s.stage = group + "/native-predecessor"
	lower, err := s.ruleOracle()
	if err != nil {
		return nil, err
	}
	if _, err = s.ruleStable(a, generation(previous)); err != nil {
		return nil, err
	}
	s.stage = group + "/healthy-listener-drain"
	if err = (*listener).stop(); err != nil {
		return nil, err
	}
	*listener = nil
	s.stage = group + "/drained-journal"
	if !ruleJournal("") {
		return nil, errContract
	}
	s.stage = group
	return s.finalRuleSelection(a, lower, s.ruleOracle)
}

func (s *suite) finalRuleSelection(a *client, lower []object, upperOracle func() ([]object, error)) (object, error) {
	group := s.stage
	s.stage = group + "/final-idle-generation"
	idle, err := s.ruleIdle(a)
	if err != nil {
		return nil, err
	}
	id := generation(idle)
	s.stage = group + "/final-pinned-page"
	page, err := api(a, s.ctx, ruleResource+"?generation="+url.QueryEscape(id), 200)
	if err != nil {
		return nil, err
	}
	rows, _, err := rulePage(page, id)
	if err != nil {
		return nil, err
	}
	s.stage = group + "/final-native-bracket"
	upper, err := upperOracle()
	if err != nil || !ruleBracket(lower, rows, upper) {
		return nil, errContract
	}
	return page, nil
}

func (s *suite) rulePages(a, b *client, dir string, v object) bool {
	expected, _, e := rulePage(v, generation(v))
	if e != nil {
		return false
	}
	target := ruleResource + "?generation=" + url.QueryEscape(generation(v)) + "&limit=1"
	browser := "/access/rules?generation=" + url.QueryEscape(generation(v)) + "&limit=1"
	args := []string{"--generation", generation(v), "--limit", "1", "pf-rules"}
	all := []object{}
	for offset := 0; offset < len(expected); offset++ {
		p, e := api(a, s.ctx, target, 200)
		rows, next, e2 := rulePage(p, generation(v))
		if e != nil || e2 != nil || len(rows) != 1 || obj(p["page"])["offset"] != json.Number(strconv.Itoa(offset)) || obj(p["page"])["limit"] != json.Number("1") {
			return false
		}
		c, e := s.cli(dir, strings.TrimPrefix(a.base, "http://"), true, args...)
		if e != nil || !sameRuleRead(p, c) {
			return false
		}
		r, e := b.get(s.ctx, browser)
		part, e2 := b.fragment(s.ctx, browser)
		if e != nil || e2 != nil || r.status != 200 || part.status != 200 || !ruleHTML(r.body, p) || !ruleHTML(part.body, p) || !ruleWorkspaceParity(r.body, part.body) {
			return false
		}
		if next != "" && !strings.Contains(string(r.body), `href="/access/rules?cursor=`+next+`"`) {
			return false
		}
		all = append(all, rows...)
		if next == "" {
			return offset == len(expected)-1 && reflect.DeepEqual(all, expected)
		}
		target = ruleResource + "?cursor=" + url.QueryEscape(next)
		browser = "/access/rules?cursor=" + url.QueryEscape(next)
		args = []string{"--cursor", next, "pf-rules"}
	}
	return false
}

// Root controls only the explicit disposable fixture. Core/CLI/Console run as
// nobody; fixed startup paths and persistent interlock are never repaired here.
func RunRules(ctx context.Context, c RuleConfig) (report Report, err error) {
	if !c.Disposable || runtime.GOOS != "openbsd" || runtime.GOARCH != "amd64" || os.Getuid() != 0 || os.Geteuid() != 0 || !executable(c.Core) || !executable(c.Control) || !executable(c.Console) {
		return report, errors.New("explicit root disposable rule candidates required")
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Minute)
	defer cancel()
	s := &suite{ctx: ctx, config: Config{Core: c.Core, Control: c.Control, Console: c.Console}, user: ruleUser, report: Report{Version: 1, Kind: ruleActiveKind, Profile: pressureProfile}, stage: "rules-fixture-profile-and-journal"}
	release, ok := command(ctx, "/sbin/sysctl", "-n", "kern.osrelease")
	if !ok || strings.TrimSpace(string(release)) != pressureRelease || !ruleJournal("") {
		return report, s.fail()
	}
	s.stage = "rules-fixture-no-existing-socket"
	if _, e := os.Lstat(ruleSocket); !os.IsNotExist(e) {
		return report, s.fail()
	}
	s.stage = "rules-fixture-no-active-worker"
	processes, ok := command(ctx, "/bin/ps", "-ax", "-o", "uid=")
	if !ok {
		return report, s.fail()
	}
	for _, id := range strings.Fields(string(processes)) {
		if id == "32765" {
			return report, s.fail()
		}
	}
	s.stage = "rules-fixture-private-init"
	dirs := []string{}
	for i := 0; i < 2; i++ {
		dir, e := os.MkdirTemp("/tmp", "arxwall-rule-state-")
		if e != nil {
			return report, s.fail()
		}
		dirs = append(dirs, dir)
		defer os.RemoveAll(dir)
		if os.Chown(dir, 65534, 65534) != nil || os.Chmod(dir, 0700) != nil {
			return report, s.fail()
		}
	}
	coreDir, consoleDir := dirs[0], dirs[1]
	for _, pair := range [][2]string{{c.Core, coreDir}, {c.Console, consoleDir}} {
		if _, ok := commandAs(ctx, ruleUser, pair[0], "init", "--state-dir", pair[1]); !ok {
			return report, s.fail()
		}
	}
	coreToken, e := token(coreDir, "management.token")
	if e != nil {
		return report, s.fail()
	}
	consoleToken, e := token(consoleDir, "console.token")
	if e != nil || coreToken == consoleToken {
		return report, s.fail()
	}
	args := []string{"serve", "--development", "--state-dir", coreDir, "--listen", "127.0.0.1:0", "--pf-rules"}
	s.stage = "rules-fixture-core-start"
	core, e := startAs(ctx, ruleUser, c.Core, "Development API listening on ", args...)
	if e != nil {
		return report, s.fail()
	}
	defer func() {
		if core != nil && core.stop() != nil {
			report = Report{}
			err = errors.Join(err, errors.New("rule Core cleanup failed"))
		}
	}()
	a := newClient(core.endpoint, coreToken, false)
	a.secrets = append(a.secrets, consoleToken)
	s.stage = "rules-fixture-initial-missing"
	missing, e := s.ruleWait(a, "", "missing", "native-error")
	if e != nil {
		return report, s.fail()
	}
	s.stage = "rules-fixture-console-start"
	console, e := startAs(ctx, ruleUser, c.Console, "Development Console listening on ", "serve", "--development", "--state-dir", consoleDir, "--core-state-dir", coreDir, "--core-endpoint", core.endpoint, "--listen", "127.0.0.1:0")
	if e != nil {
		return report, s.fail()
	}
	defer func() {
		if console != nil && console.stop() != nil {
			report = Report{}
			err = errors.Join(err, errors.New("rule Console cleanup failed"))
		}
	}()
	b := newClient(console.endpoint, "", true)
	b.secrets = []string{coreToken, consoleToken}
	s.stage = "rules-fixture-console-login"
	if _, e = s.login(b, consoleToken); e != nil {
		return report, s.fail()
	}
	s.stage = "rules-missing-api-cli-console"
	p, e := api(a, ctx, ruleResource+"?generation="+generation(missing), 200)
	if e != nil || !s.ruleCompare(a, b, coreDir, p) {
		return report, s.fail()
	}
	s.pass(s.stage)
	s.stage = "rules-capability-authentication-and-selectors"
	status, e := api(a, ctx, "/api/v1/status", 200)
	if e != nil || obj(status["implemented"])["pf_rules"] != true || obj(status["implemented"])["pf"] != false {
		return report, s.fail()
	}
	unauth := newClient(core.endpoint, "", false)
	f, e := api(unauth, ctx, ruleResource, 401)
	if e != nil || !apiFailure(f, "unauthorized") {
		return report, s.fail()
	}
	for _, q := range []string{"limit=501", "limit=01", "cursor=x&limit=1", "generation=bad", "limit=1&limit=2"} {
		f, e = api(a, ctx, ruleResource+"?"+q, 400)
		if e != nil || !apiFailure(f, "invalid_query") {
			return report, s.fail()
		}
		r, e := b.get(ctx, "/access/rules?"+q)
		if e != nil || r.status != 400 {
			return report, s.fail()
		}
	}
	s.pass(s.stage)
	listener, e := startRuleListener(ctx)
	if e != nil {
		return report, s.fail()
	}
	defer func() {
		if listener != nil && listener.stop() != nil {
			report = Report{}
			err = errors.Join(err, errors.New("rule listener cleanup failed"))
		}
	}()
	s.stage = "rules-native-oracle-api-cli-console-and-pages"
	ready, e := s.ruleStable(a, generation(missing))
	if e != nil || !s.ruleCompare(a, b, coreDir, ready) || !s.rulePages(a, b, coreDir, ready) {
		return report, s.fail()
	}
	summary, e := api(a, ctx, "/api/v1/observations/current?generation="+generation(ready), 200)
	if e != nil || obj(summary["pf_rules"])["count"] != json.Number("3") || obj(summary["pf_rules"])["scope"] != ready["scope"] || obj(summary["pf_rules"])["scanned"] != ready["scanned"] {
		return report, s.fail()
	}
	s.pass(s.stage)
	ready, e = s.rulePeerDenials(a, b, coreDir, core, listener, ready)
	if e != nil {
		return report, s.fail()
	}
	ready, e = s.ruleAdmissionFailures(a, b, coreDir, core, &listener, ready)
	if e != nil {
		return report, s.fail()
	}
	s.stage = "rules-pinned-cache-remains-immutable"
	for i := 0; i < 20; i++ {
		p, e = api(a, ctx, ruleResource+"?generation="+generation(ready), 200)
		if e != nil || !sameRuleRead(ready, p) {
			return report, s.fail()
		}
	}
	s.pass(s.stage)
	s.stage = "rules-listener-outage-retains-stale-facts"
	ready, e = s.drainRuleSelection(a, &listener, ready)
	if e != nil {
		return report, s.fail()
	}
	s.stage = "rules-listener-outage-retains-stale-facts/explicit-failed-refresh"
	if !s.pfRefresh(a) {
		return report, s.fail()
	}
	s.stage = "rules-listener-outage-retains-stale-facts/selected-stale-status"
	staleSummary, e := s.ruleWait(a, generation(ready), "stale", "native-error")
	if e != nil || obj(staleSummary["os"])["state"] != "ready" {
		return report, s.fail()
	}
	s.stage = "rules-listener-outage-retains-stale-facts/selected-stale-public-views"
	stale, e := api(a, ctx, ruleResource+"?generation="+generation(staleSummary), 200)
	if e != nil || !s.ruleCompare(a, b, coreDir, stale) {
		return report, s.fail()
	}
	s.stage = "rules-listener-outage-retains-stale-facts/retained-exact-facts"
	for _, k := range []string{"scope", "scanned", "page"} {
		if !reflect.DeepEqual(stale[k], ready[k]) {
			return report, s.fail()
		}
	}
	for _, k := range []string{"facts_started", "facts_completed", "count"} {
		if obj(stale["section"])[k] != obj(ready["section"])[k] {
			return report, s.fail()
		}
	}
	s.stage = "rules-listener-outage-retains-stale-facts/pinned-predecessor"
	if !s.ruleCompare(a, b, coreDir, ready) {
		return report, s.fail()
	}
	s.pass("rules-listener-outage-retains-stale-facts")
	s.stage = "rules-explicit-fixture-restart-recovers"
	if !ruleJournal("") || os.Remove(ruleSocket) != nil {
		return report, s.fail()
	}
	listener, e = startRuleListener(ctx)
	if e != nil {
		return report, s.fail()
	}
	recovered, e := s.ruleStable(a, generation(stale))
	if e != nil || !s.ruleCompare(a, b, coreDir, recovered) || !s.ruleCompare(a, b, coreDir, stale) {
		return report, s.fail()
	}
	s.pass(s.stage)
	s.stage = "rules-failed-dispatch-preserves-interlock"
	recovered, e = s.publicRuleWorkerFailures(a, b, coreDir, core, &listener, recovered)
	if e != nil {
		return report, s.fail()
	}
	recovered, e = s.ruleActiveDispatch(a, b, coreDir, core, &listener, recovered)
	if e != nil {
		return report, s.fail()
	}
	const dispatch = "rules-failed-dispatch-preserves-interlock"
	s.stage = dispatch
	recovered, e = s.drainRuleSelection(a, &listener, recovered)
	if e != nil {
		return report, s.fail()
	}
	s.stage = dispatch + "/remove-drained-socket"
	if os.Remove(ruleSocket) != nil {
		return report, s.fail()
	}
	s.stage = dispatch + "/install-fixture"
	if _, ok := command(ctx, "/usr/bin/install", "-m", "555", "/home/arxwall-listener-fixtures/child-2", ruleImage); !ok {
		return report, s.fail()
	}
	s.stage = dispatch + "/listener-start"
	listener, e = startRuleListener(ctx)
	if e != nil {
		return report, s.fail()
	}
	s.stage = dispatch + "/request-refresh"
	if !s.pfRefresh(a) {
		return report, s.fail()
	}
	s.stage = dispatch + "/await-stale-observation"
	fatalSummary, e := s.ruleWait(a, generation(recovered), "stale", "native-error")
	if e != nil {
		return report, s.fail()
	}
	select {
	case e := <-listener.done:
		listener = nil
		var exit *exec.ExitError
		if !errors.As(e, &exit) || exit.ExitCode() != 70 {
			s.stage = dispatch + "/listener-exit-status"
			return report, s.fail()
		}
	case <-time.After(10 * time.Second):
		s.stage = dispatch + "/listener-exit-deadline"
		return report, s.fail()
	}
	s.stage = dispatch + "/journal-after-exit"
	if !ruleJournal("!") {
		return report, s.fail()
	}
	s.stage = dispatch + "/read-stale-page"
	fatal, e := api(a, ctx, ruleResource+"?generation="+generation(fatalSummary), 200)
	if e != nil || !s.ruleCompare(a, b, coreDir, fatal) {
		return report, s.fail()
	}
	s.stage = dispatch + "/retained-page"
	if !reflect.DeepEqual(fatal["page"], recovered["page"]) {
		return report, s.fail()
	}
	s.stage = dispatch + "/remove-stopped-socket"
	if os.Remove(ruleSocket) != nil {
		return report, s.fail()
	}
	s.stage = dispatch + "/restart-refusal"
	if !ruleRestartRefused(ctx) {
		return report, s.fail()
	}
	s.stage = dispatch + "/journal-after-restart-refusal"
	if !ruleJournal("!") {
		return report, s.fail()
	}
	s.pass(dispatch)
	s.stage = "rules-core-restart-expires-api-cli-and-html"
	oldID := generation(recovered)
	firstPage, e := api(a, ctx, ruleResource+"?generation="+oldID+"&limit=1", 200)
	if e != nil {
		return report, s.fail()
	}
	cursor := text(obj(firstPage["page"])["next_cursor"])
	if cursor == "" {
		return report, s.fail()
	}
	if core.stop() != nil {
		return report, s.fail()
	}
	core = nil
	args[5] = strings.TrimPrefix(a.base, "http://")
	core, e = startAs(ctx, ruleUser, c.Core, "Development API listening on ", args...)
	if e != nil {
		return report, s.fail()
	}
	restarted, e := s.ruleWait(a, "", "missing", "native-error")
	if e != nil {
		return report, s.fail()
	}
	p, e = api(a, ctx, ruleResource+"?generation="+generation(restarted), 200)
	if e != nil || !s.ruleCompare(a, b, coreDir, p) {
		return report, s.fail()
	}
	for _, selector := range []string{"generation=" + oldID, "cursor=" + cursor} {
		f, e = api(a, ctx, ruleResource+"?"+selector, 410)
		if e != nil || !apiFailure(f, "generation_expired") {
			return report, s.fail()
		}
		r, e := b.get(ctx, "/access/rules?"+selector)
		part, e2 := b.fragment(ctx, "/access/rules?"+selector)
		if e != nil || e2 != nil || r.status != 410 || part.status != 410 || strings.Contains(string(r.body), "<table>") || strings.Contains(string(part.body), "<table>") || htmlGeneration(r.body) != "" || !workspaceParity(r.body, part.body) {
			return report, s.fail()
		}
	}
	for _, options := range [][]string{{"--generation", oldID, "pf-rules"}, {"--cursor", cursor, "pf-rules"}} {
		f, e = s.cli(coreDir, core.endpoint, false, options...)
		if e != nil || !apiFailure(f, "generation_expired") {
			return report, s.fail()
		}
	}
	if !ruleJournal("!") {
		return report, s.fail()
	}
	s.pass(s.stage)
	s.stage = "rules-owned-process-and-listener-shutdown"
	if console.stop() != nil {
		return report, s.fail()
	}
	console = nil
	if core.stop() != nil {
		return report, s.fail()
	}
	core = nil
	if conn, e := net.DialTimeout("unix", ruleSocket, time.Second); e == nil {
		conn.Close()
		return report, s.fail()
	}
	if !ruleJournal("!") {
		return report, s.fail()
	}
	s.pass(s.stage)
	return s.report, nil
}
