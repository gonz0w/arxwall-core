// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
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

func forwardingRuleListener(ctx context.Context) (*service, error) {
	c := exec.CommandContext(ctx, ruleLauncher)
	c.Env = cleanEnvironment()
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	c.Cancel = func() error { return syscall.Kill(-c.Process.Pid, syscall.SIGKILL) }
	c.WaitDelay = 2 * time.Second
	if c.Start() != nil {
		return nil, errContract
	}
	h := &service{cmd: c, done: make(chan struct{})}
	go func() { h.err = c.Wait(); close(h.done) }()
	until := time.Now().Add(10 * time.Second)
	for time.Now().Before(until) && ctx.Err() == nil {
		select {
		case <-h.done:
			return nil, errContract
		default:
		}
		f, e := os.Lstat(ruleSocket)
		if e == nil && f.Mode()&os.ModeSocket != 0 && f.Mode().Perm() == 0660 {
			data, ok := command(ctx, "/bin/ps", "-p", strconv.Itoa(c.Process.Pid), "-o", "uid=,gid=,stat=")
			fields := strings.Fields(string(data))
			if ok && len(fields) == 3 && fields[0] == "0" && fields[1] == "0" && strings.Contains(fields[2], "p") {
				return h, nil
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(20 * time.Millisecond):
		}
	}
	h.kill()
	return nil, errContract
}

// No process is signalled based on this inventory. Unknown/interrupted ownership
// fails this idle-only scope; it never grants permission to clear an interlock.
func ruleForwardingIdleProcesses(data []byte, listener int) bool {
	if len(data) == 0 || len(data) > 2<<20 {
		return false
	}
	found := listener == 0
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 5 {
			return false
		}
		values := make([]int, 4)
		for i := range values {
			n, e := strconv.Atoi(fields[i])
			if e != nil || n < 0 || strconv.Itoa(n) != fields[i] {
				return false
			}
			values[i] = n
		}
		if values[0] < 1 {
			return false
		}
		if listener > 0 && values[0] == listener {
			if values[2] != 0 || values[3] != 0 {
				return false
			}
			found = true
			continue
		}
		if listener > 0 && values[1] == listener || values[2] == 32765 || values[3] == 32765 || fields[4] == "worker" || strings.HasPrefix(fields[4], "arxwall-rule-r") {
			return false
		}
	}
	return found
}
func ruleForwardingIdle(ctx context.Context, listener int) bool {
	if !ruleJournal("") {
		return false
	}
	data, ok := command(ctx, "/bin/ps", "-axo", "pid=,ppid=,uid=,gid=,ucomm=")
	return ok && ruleForwardingIdleProcesses(data, listener) && ruleJournal("")
}
func ruleForwardingDeadSocket() bool {
	f, e := os.Lstat(ruleSocket)
	if e != nil || f.Mode()&os.ModeSocket == 0 || f.Mode().Perm() != 0660 {
		return false
	}
	st, ok := f.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 || st.Gid != 65534 {
		return false
	}
	c, e := net.DialTimeout("unix", ruleSocket, time.Second)
	if e == nil {
		c.Close()
		return false
	}
	return errors.Is(e, syscall.ECONNREFUSED)
}

// ruleForwardingRetained compares complete labelled pages, not just visible rows.
func ruleForwardingRetained(ready, stale object) bool {
	if _, next, e := rulePage(ready, generation(ready)); e != nil || next != "" {
		return false
	}
	if _, next, e := rulePage(stale, generation(stale)); e != nil || next != "" {
		return false
	}
	a, b := obj(ready["section"]), obj(stale["section"])
	if a["state"] != "ready" || b["state"] != "stale" || b["latest_status"] != "native-error" || generation(ready) == generation(stale) {
		return false
	}
	for _, key := range []string{"scope", "scanned", "page"} {
		if !reflect.DeepEqual(ready[key], stale[key]) {
			return false
		}
	}
	for _, key := range []string{"facts_started", "facts_completed", "count"} {
		if !reflect.DeepEqual(a[key], b[key]) {
			return false
		}
	}
	return true
}

// RunRulesForwarding owns an idle-listener fault only. Nonempty state or any
// dispatch/worker survivor refuses recovery; no marker reset exists here.
func RunRulesForwarding(ctx context.Context, c RuleConfig, input io.Reader, output io.Writer) error {
	return runRulesForwarding(ctx, c, input, output, ruleForwardingIdleFault)
}

type ruleForwardingFault uint8

const (
	ruleForwardingIdleFault ruleForwardingFault = iota
	ruleForwardingAdmissionFault
	ruleForwardingActiveFault
)

func runRulesForwarding(ctx context.Context, c RuleConfig, input io.Reader, output io.Writer, fault ruleForwardingFault) (err error) {
	admission, active := fault == ruleForwardingAdmissionFault, fault == ruleForwardingActiveFault
	if !c.Disposable || runtime.GOOS != "openbsd" || runtime.GOARCH != "amd64" || os.Getuid() != 0 || os.Geteuid() != 0 || !executable(c.Core) || !executable(c.Control) || !executable(ruleLauncher) {
		return errors.New("explicit root disposable rule forwarding candidates required")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Minute)
	defer cancel()
	s := &suite{ctx: ctx, config: Config{Core: c.Core, Control: c.Control, Native: true}, user: ruleUser}
	s.stage = "active-forwarding/bootstrap"
	defer func() {
		if active && err != nil {
			err = s.fail()
		}
	}()
	if !ruleForwardingIdle(ctx, 0) {
		return errContract
	}
	dir, e := os.MkdirTemp("/tmp", "arxwall-rule-forwarding-")
	if e != nil {
		return errContract
	}
	defer os.RemoveAll(dir)
	if os.Chown(dir, 65534, 65534) != nil || os.Chmod(dir, 0700) != nil {
		return errContract
	}
	if _, ok := commandAs(ctx, ruleUser, c.Core, "init", "--state-dir", dir); !ok {
		return errContract
	}
	if _, ok := commandAs(ctx, ruleUser, c.Core, "init", "--state-dir", dir); ok {
		return errContract
	}
	secret, e := token(dir, "management.token")
	if e != nil {
		return errContract
	}
	listener, e := forwardingRuleListener(ctx)
	if e != nil {
		return errContract
	}
	defer func() {
		if listener != nil {
			listener.kill()
		}
	}()
	core, e := startAs(ctx, ruleUser, c.Core, "Development API listening on ", "serve", "--development", "--state-dir", dir, "--listen", "127.0.0.1:0", "--pf-rules")
	if e != nil {
		return errContract
	}
	defer func() {
		if core != nil {
			core.kill()
		}
	}()
	a := newClient(core.endpoint, secret, false)
	contextID := ""
	continuity := func(v object) bool {
		select {
		case <-core.done:
			return false
		default:
		}
		same, err := token(dir, "management.token")
		if err != nil || same != secret {
			return false
		}
		id := strings.Split(generation(v), ".")[0]
		if contextID != "" && id != contextID {
			return false
		}
		contextID = id
		p, err := api(a, ctx, "/api/v1/observations/current/interfaces?generation="+url.QueryEscape(generation(v))+"&limit=500", 200)
		if err != nil {
			return false
		}
		rows, next, err := page(p, "interfaces", generation(v))
		if err != nil || next != "" || !s.nativeFacts(v, rows) {
			return false
		}
		cli, err := s.cli(dir, core.endpoint, true, "--generation", generation(v), "current")
		return err == nil && summary(cli) && generation(cli) == generation(v) && reflect.DeepEqual(v["os"], cli["os"])
	}
	selected := func(v object) (object, error) {
		id := generation(v)
		p, err := api(a, ctx, ruleResource+"?generation="+url.QueryEscape(id)+"&limit=500", 200)
		if err != nil {
			return nil, errContract
		}
		_, next, err := rulePage(p, id)
		cli, err2 := s.cli(dir, core.endpoint, true, "--generation", id, "--limit", "500", "pf-rules")
		if err != nil || next != "" || err2 != nil || !sameRuleRead(p, cli) {
			return nil, errContract
		}
		return p, nil
	}
	unchanged := func(p object) bool {
		v, err := api(a, ctx, ruleResource+"?generation="+url.QueryEscape(generation(p))+"&limit=500", 200)
		cli, err2 := s.cli(dir, core.endpoint, true, "--generation", generation(p), "--limit", "500", "pf-rules")
		return err == nil && err2 == nil && sameRuleRead(p, v) && sameRuleRead(p, cli)
	}
	oracle := func() ([]object, error) {
		rows := []object{}
		for i, label := range []string{"fixture-v4", "fixture-v6", "fixture-out-v4", "fixture-out-v6"} {
			data, ok := command(ctx, "/sbin/pfctl", "-R", strconv.Itoa(i+4), "-s", "labels")
			row, valid := ruleOracleText(data, i+4)
			if !ok || !valid || row["label"] != label {
				return nil, errContract
			}
			rows = append(rows, row)
		}
		return rows, nil
	}
	stable := func(old string) (object, error) {
		for i := 0; i < 4; i++ {
			before, err := oracle()
			if err != nil || !s.pfRefresh(a) {
				return nil, errContract
			}
			v, err := s.ruleWait(a, old, "ready", "ready")
			if err != nil || !continuity(v) {
				return nil, errContract
			}
			p, err := selected(v)
			if err != nil {
				return nil, errContract
			}
			rows, next, err := rulePage(p, generation(p))
			after, err2 := oracle()
			if err == nil && err2 == nil && next == "" && p["scanned"] == json.Number("8") && obj(p["page"])["total"] == json.Number("4") && ruleBracket(before, rows, after) {
				return p, nil
			}
			old = generation(v)
		}
		return nil, errContract
	}
	if _, e = stable(""); e != nil {
		return errContract
	}
	for _, credential := range []string{"", "invalid"} {
		v, err := api(newClient(core.endpoint, credential, false), ctx, "/api/v1/status", 401)
		if err != nil || !apiFailure(v, "unauthorized") {
			return errContract
		}
	}
	emit := func(stage string, checks ...string) error {
		return json.NewEncoder(output).Encode(CoreForwardingReceipt{1, stage, checks})
	}
	if emit("ready", "exclusive-core-bootstrap", "fixed-pledged-listener-native-worker", "native-rule-oracle-api-cli", "authentication-denials") != nil {
		return errContract
	}
	reader := bufio.NewScanner(input)
	reader.Buffer(make([]byte, 32), 64)
	if forwardingCommand(ctx, reader, "kill") != nil {
		return errContract
	}
	s.stage = "active-forwarding/predecessor"
	v, e := s.ruleWait(a, "", "ready", "ready")
	if e != nil {
		return errContract
	}
	ready, e := selected(v)
	if e != nil || !ruleForwardingIdle(ctx, listener.cmd.Process.Pid) {
		return errContract
	}
	var activeFault *ruleActiveForwarding
	if active {
		activeFault = &ruleActiveForwarding{s: s, core: core, listener: &listener, client: a, stable: stable, selected: selected, oracle: oracle}
		ready, e = activeFault.prepare(ready)
		if e != nil {
			return errContract
		}
	}
	var held *admissionProbe
	entry := 0
	if admission {
		held, e = startAdmissionProbe(ctx)
		if e != nil {
			return errContract
		}
		defer held.service.kill()
		entry, e = waitAdmissionEntry(ctx, listener.cmd.Process.Pid)
		if e != nil {
			return errContract
		}
		// While this entry waits for bytes, no new successful rule read can finish.
		v, e = api(a, ctx, "/api/v1/observations/current", 200)
		if e != nil || !summary(v) || obj(v["pf_rules"])["state"] != "ready" || obj(v["pf_rules"])["latest_status"] != "ready" {
			return errContract
		}
		ready, e = selected(v)
		pid, ok := admissionInventory(ctx, listener.cmd.Process.Pid, entry)
		if e != nil || !ok || pid != entry || !ruleJournal("!") {
			return errContract
		}
	}
	s.stage = "active-forwarding/owned-listener-sigkill"
	if pfForwardingExit(ctx, listener, syscall.SIGKILL) != nil {
		return errContract
	}
	listener = nil
	if active && activeFault.afterKill() != nil {
		return errContract
	}
	if admission {
		pid, ok := admissionInventory(ctx, 0, entry)
		data, valid := command(ctx, "/usr/bin/fstat", "-p", strconv.Itoa(entry))
		if !ok || pid != entry || !valid || !admissionDescriptors(data) || !ruleJournal("!") || !held.finish(ctx) || !waitAdmissionGone(ctx, entry) || !ruleJournal("!") {
			return errContract
		}
	}
	idle := func() bool {
		if active {
			return activeFault.idle()
		}
		if admission {
			return ruleJournal("!") && admissionNoSurvivors(ctx) && ruleJournal("!")
		}
		return ruleForwardingIdle(ctx, 0)
	}
	s.stage = "active-forwarding/retained-interlock-and-public-facts"
	if !ruleForwardingDeadSocket() || !idle() || !s.pfRefresh(a) {
		return errContract
	}
	v, e = s.ruleWait(a, generation(ready), "stale", "native-error")
	if e != nil || !continuity(v) {
		return errContract
	}
	stale, e := selected(v)
	if e != nil {
		return errContract
	}
	retained := ruleForwardingRetained(ready, stale)
	if active {
		retained = ruleRetainedFailure(ready, stale)
	}
	if !retained || !unchanged(ready) {
		return errContract
	}
	killChecks := []string{"idle-owned-listener-sigkill-reaped", "empty-marker-no-dispatch-worker-survivors", "retained-socket-no-listener", "same-core-native-api-cli", "stale-rule-facts-times-selection-retained"}
	if admission {
		killChecks = []string{"actual-held-admission-before-pf-worker", "owned-listener-sigkill-with-observed-entry-survivor", "native-admission-eof-no-facts-entry-disappeared", "marked-journal-no-dispatch-worker-survivors", "retained-socket-no-listener", "same-core-native-api-cli", "stale-rule-facts-times-selection-retained"}
	}
	if active {
		killChecks = activeForwardingKilledChecks
	}
	if emit("killed", killChecks...) != nil {
		return errContract
	}
	if forwardingCommand(ctx, reader, "restart") != nil {
		return errContract
	}
	s.stage = "active-forwarding/refused-restart-and-explicit-recovery"
	if !ruleRestartRefused(ctx) || !ruleForwardingDeadSocket() || !idle() {
		return errContract
	}
	if active {
		if !removeOwnedRuleSocket() {
			return errContract
		}
	} else if os.Remove(ruleSocket) != nil {
		return errContract
	}
	if admission {
		if !ruleRestartRefused(ctx) || !ruleJournal("!") || !admissionNoSurvivors(ctx) {
			return errContract
		}
		if _, e = os.Lstat(ruleSocket); !os.IsNotExist(e) || !resetAdmissionJournal(ctx) {
			return errContract
		}
	}
	if active && activeFault.recover() != nil {
		return errContract
	}
	if !active {
		listener, e = forwardingRuleListener(ctx)
		if e != nil {
			return errContract
		}
	}
	s.stage = "active-forwarding/native-public-recovery"
	if _, e = stable(generation(stale)); e != nil || !unchanged(stale) || active && !activeFault.restored() {
		return errContract
	}
	recoverChecks := []string{"retained-endpoint-restart-refused", "empty-marker-no-survivors-before-socket-reconciliation", "same-listener-entry-worker-native-rules-recovered", "same-core-context-credential", "stale-selection-unchanged"}
	if admission {
		recoverChecks = []string{"retained-endpoint-restart-refused", "marked-journal-restart-refused-without-socket", "exclusive-same-inode-known-marker-no-survivors-reconciliation", "same-listener-entry-worker-native-rules-recovered", "same-core-context-credential", "stale-selection-unchanged"}
	}
	if active {
		recoverChecks = activeForwardingRecoveredChecks
	}
	if emit("recovered", recoverChecks...) != nil {
		return errContract
	}
	if forwardingCommand(ctx, reader, "stop") != nil {
		return errContract
	}
	s.stage = "active-forwarding/final-owned-shutdown"
	v, e = s.ruleWait(a, "", "ready", "ready")
	if e != nil || !continuity(v) {
		return errContract
	}
	if _, e = selected(v); e != nil {
		return errContract
	}
	if core.stop() != nil {
		return errContract
	}
	core = nil
	if listener.cmd.Process.Signal(syscall.SIGTERM) != nil {
		return errContract
	}
	select {
	case <-listener.done:
	case <-ctx.Done():
		return errContract
	case <-time.After(15 * time.Second):
		return errContract
	}
	if listener.err != nil {
		return errContract
	}
	listener = nil
	if !ruleForwardingDeadSocket() || !ruleForwardingIdle(ctx, 0) || os.Remove(ruleSocket) != nil || os.RemoveAll(dir) != nil {
		return errContract
	}
	if _, e = os.Lstat(dir); !os.IsNotExist(e) {
		return errContract
	}
	if active && !activeFault.restored() {
		return errContract
	}
	stopChecks := []string{"owned-core-listener-clean-exits", "empty-marker-no-dispatch-worker-survivors", "listeners-released", "private-socket-core-state-removed"}
	if active {
		stopChecks = append(stopChecks, "intact-failed-archive-and-original-worker-preserved")
	}
	return emit("stopped", stopChecks...)
}
