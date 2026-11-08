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
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// pfForwardingStart owns a reviewed disposable launcher, never an installed
// service. Bind-time root authority and actual dropped worker identity are gates.
func pfForwardingStart(ctx context.Context, launcher, socket string) (*service, error) {
	c := exec.CommandContext(ctx, launcher, "-test.run=^TestNativeServerChild$", "-helper-socket="+socket)
	c.Env = cleanEnvironment()
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	c.Cancel = func() error { return syscall.Kill(-c.Process.Pid, syscall.SIGKILL) }
	c.WaitDelay = 2 * time.Second
	if c.Start() != nil {
		return nil, errContract
	}
	h := &service{cmd: c, done: make(chan struct{})}
	go func() { h.err = c.Wait(); close(h.done) }()
	until := time.Now().Add(20 * time.Second)
	for time.Now().Before(until) && ctx.Err() == nil {
		select {
		case <-h.done:
			return nil, errContract
		default:
		}
		v, e := pfExchange(socket, nil, nil)
		if e == nil && v["status"] == "unauthorized" && v["pf"] == nil {
			data, ok := command(ctx, "/bin/ps", "-p", strconv.Itoa(h.cmd.Process.Pid), "-o", "uid=,gid=")
			if ok && reflect.DeepEqual(strings.Fields(string(data)), []string{"32766", "32766"}) {
				return h, nil
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(50 * time.Millisecond):
		}
	}
	h.kill()
	return nil, errContract
}

func pfForwardingExit(ctx context.Context, h *service, signal syscall.Signal) error {
	if h.cmd.Process.Signal(signal) != nil {
		return errContract
	}
	select {
	case <-h.done:
	case <-ctx.Done():
		return errContract
	case <-time.After(5 * time.Second):
		return errContract
	}
	exit, ok := h.err.(*exec.ExitError)
	if !ok {
		return errContract
	}
	status, ok := exit.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != signal {
		return errContract
	}
	return nil
}

func pfForwardingSocket(socket string) bool {
	f, e := os.Lstat(socket)
	if e != nil || f.Mode()&os.ModeSocket == 0 || f.Mode().Perm() != 0660 {
		return false
	}
	st, ok := f.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 || st.Gid != 32767 {
		return false
	}
	c, e := net.DialTimeout("unixpacket", socket, time.Second)
	if e == nil {
		c.Close()
		return false
	}
	return errors.Is(e, syscall.ECONNREFUSED)
}

// RunPFForwarding is a root-owned isolated fixture controller. Product Core/CLI
// run as UID/GID 32767; helper drops permanently to separate UID/GID 32766.
// Root operations are fixed fixture lifecycle and independent PF/identity reads.
func RunPFForwarding(ctx context.Context, c PFConfig, input io.Reader, output io.Writer) error {
	if !c.Disposable || runtime.GOOS != "openbsd" || runtime.GOARCH != "amd64" || os.Getuid() != 0 || os.Geteuid() != 0 || !executable(c.Core) || !executable(c.Control) || !executable(c.Launcher) {
		return errors.New("explicit root disposable PF forwarding candidates required")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Minute)
	defer cancel()
	s := &suite{ctx: ctx, config: Config{Core: c.Core, Control: c.Control, Native: true}, user: pfUser}
	dir, e := os.MkdirTemp("/tmp", "arxwall-pf-forwarding-")
	if e != nil {
		return errContract
	}
	defer os.RemoveAll(dir)
	socketDir, coreDir := filepath.Join(dir, "helper"), filepath.Join(dir, "core")
	if os.Chmod(dir, 0711) != nil || os.Mkdir(socketDir, 0710) != nil || os.Chown(socketDir, 0, 32767) != nil || os.Mkdir(coreDir, 0700) != nil || os.Chown(coreDir, 32767, 32767) != nil {
		return errContract
	}
	socket := filepath.Join(socketDir, "socket")
	if _, ok := commandAs(ctx, pfUser, c.Core, "init", "--state-dir", coreDir); !ok {
		return errContract
	}
	if _, ok := commandAs(ctx, pfUser, c.Core, "init", "--state-dir", coreDir); ok {
		return errContract
	}
	secret, e := token(coreDir, "management.token")
	if e != nil {
		return errContract
	}
	helper, e := pfForwardingStart(ctx, c.Launcher, socket)
	if e != nil {
		return errContract
	}
	defer func() {
		if helper != nil {
			helper.kill()
		}
	}()
	core, e := startAs(ctx, pfUser, c.Core, "Development API listening on ", "serve", "--development", "--state-dir", coreDir, "--listen", "127.0.0.1:0", "--pf-helper-socket", socket)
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
		same, err := token(coreDir, "management.token")
		if err != nil || same != secret {
			return false
		}
		id := strings.Split(generation(v), ".")[0]
		if contextID != "" && contextID != id {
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
		cli, err := s.cli(coreDir, core.endpoint, true, "--generation", generation(v), "current")
		return err == nil && summary(cli) && generation(cli) == generation(v) && reflect.DeepEqual(v["os"], cli["os"])
	}
	parity := func(v object) bool {
		id := generation(v)
		p, err := api(a, ctx, "/api/v1/observations/current/pf?generation="+url.QueryEscape(id), 200)
		if err != nil || !pfSection(p, id) || !reflect.DeepEqual(v["pf"], p["pf"]) {
			return false
		}
		cli, err := s.cli(coreDir, core.endpoint, true, "--generation", id, "pf")
		return err == nil && pfSection(cli, id) && reflect.DeepEqual(v["pf"], cli["pf"])
	}
	stable := func(old string) (object, error) {
		// At most five independently bracketed attempts, only for ordinary PF churn.
		for i := 0; i < 5; i++ {
			raw, ok := command(ctx, "/sbin/pfctl", "-s", "info")
			before, valid := pfOracle(raw)
			if !ok || !valid || !s.pfRefresh(a) {
				return nil, errContract
			}
			v, err := s.pfWait(a, old, "ready", "ready")
			if err != nil || !parity(v) || !continuity(v) {
				return nil, errContract
			}
			raw, ok = command(ctx, "/sbin/pfctl", "-s", "info")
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
	initial, e := stable("")
	if e != nil {
		return errContract
	}
	for _, credential := range []string{"", "invalid"} {
		denied, err := api(newClient(core.endpoint, credential, false), ctx, "/api/v1/status", 401)
		if err != nil || !apiFailure(denied, "unauthorized") {
			return errContract
		}
	}
	emit := func(stage string, checks ...string) error {
		return json.NewEncoder(output).Encode(CoreForwardingReceipt{1, stage, checks})
	}
	if emit("ready", "exclusive-core-bootstrap", "root-bind-dropped-worker", "native-pf-oracle-api-cli", "authentication-denials") != nil {
		return errContract
	}
	reader := bufio.NewScanner(input)
	reader.Buffer(make([]byte, 32), 64)
	if forwardingCommand(ctx, reader, "kill") != nil {
		return errContract
	}
	// Capture the latest successful generation immediately before killing the helper.
	ready, e := s.pfWait(a, "", "ready", "ready")
	if e != nil || !parity(ready) {
		return errContract
	}
	if generation(ready) == "" || generation(initial) == "" || pfForwardingExit(ctx, helper, syscall.SIGKILL) != nil {
		return errContract
	}
	helper = nil
	if !pfForwardingSocket(socket) || !s.pfRefresh(a) {
		return errContract
	}
	stale, e := s.pfWait(a, generation(ready), "stale", "native-error")
	if e != nil || !continuity(stale) || !parity(stale) || !parity(ready) || !pfRetained(ready, stale) {
		return errContract
	}
	if emit("killed", "owned-helper-sigkill-reaped", "retained-socket-no-listener", "same-core-native-api-cli", "stale-native-error-retains-facts-and-selection") != nil {
		return errContract
	}
	if forwardingCommand(ctx, reader, "restart") != nil {
		return errContract
	}
	// The reviewed helper refuses an existing endpoint. Only this controller may
	// remove its exact owned dead socket, after verifying ownership and refusal.
	if _, ok := command(ctx, c.Launcher, "-test.run=^TestNativeServerChild$", "-helper-socket="+socket); ok {
		return errContract
	}
	if !pfForwardingSocket(socket) || os.Remove(socket) != nil {
		return errContract
	}
	helper, e = pfForwardingStart(ctx, c.Launcher, socket)
	if e != nil {
		return errContract
	}
	recovered, e := stable(generation(stale))
	if e != nil || generation(recovered) == generation(stale) || !parity(stale) {
		return errContract
	}
	if emit("recovered", "retained-endpoint-restart-refused", "owned-dead-socket-reconciled", "same-helper-native-pf-recovered", "same-core-context-credential", "stale-selection-unchanged") != nil {
		return errContract
	}
	if forwardingCommand(ctx, reader, "stop") != nil {
		return errContract
	}
	final, e := s.pfWait(a, "", "ready", "ready")
	if e != nil || !continuity(final) || !parity(final) {
		return errContract
	}
	if core.stop() != nil {
		return errContract
	}
	core = nil
	if pfForwardingExit(ctx, helper, syscall.SIGTERM) != nil {
		return errContract
	}
	helper = nil
	if !pfForwardingSocket(socket) || os.RemoveAll(dir) != nil {
		return errContract
	}
	if _, e = os.Lstat(dir); !os.IsNotExist(e) {
		return errContract
	}
	return emit("stopped", "owned-core-clean-exit", "owned-helper-sigterm-reaped", "listeners-released", "private-socket-state-removed")
}

// Failed PF collection must retain exact last-good facts and successful times.
func pfRetained(ready, stale object) bool {
	if !pfSection(ready, generation(ready)) || !pfSection(stale, generation(stale)) || obj(ready["pf"])["state"] != "ready" || obj(stale["pf"])["state"] != "stale" || obj(stale["pf"])["latest_status"] != "native-error" || generation(ready) == generation(stale) {
		return false
	}
	for _, key := range []string{"facts", "facts_started", "facts_completed"} {
		if !reflect.DeepEqual(obj(ready["pf"])[key], obj(stale["pf"])[key]) {
			return false
		}
	}
	return true
}
