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
	"strings"
	"syscall"
	"time"
)

// RunConsoleForwarding kills only the actual owned Console. Core and independent
// source/destination traffic continue; fixed host commands bracket each phase.
func RunConsoleForwarding(ctx context.Context, config Config, input io.Reader, output io.Writer) error {
	if !config.Disposable || os.Getuid() == 0 || os.Geteuid() == 0 || !executable(config.Core) || !executable(config.Control) || !executable(config.Console) || config.Native && (runtime.GOOS != "openbsd" || runtime.GOARCH != "amd64") {
		return errors.New("explicit unprivileged disposable Console candidates required")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Minute)
	defer cancel()
	s := &suite{ctx: ctx, config: config}
	directory, e := os.MkdirTemp("", "arxwall-forwarding-console-")
	if e != nil {
		return errContract
	}
	defer os.RemoveAll(directory)
	coreDir, consoleDir := filepath.Join(directory, "core"), filepath.Join(directory, "console")
	if os.Mkdir(coreDir, 0700) != nil || os.Mkdir(consoleDir, 0700) != nil {
		return errContract
	}
	for _, pair := range [][2]string{{config.Core, coreDir}, {config.Console, consoleDir}} {
		if _, ok := command(ctx, pair[0], "init", "--state-dir", pair[1]); !ok {
			return errContract
		}
		if _, ok := command(ctx, pair[0], "init", "--state-dir", pair[1]); ok {
			return errContract
		}
	}
	coreSecret, e := token(coreDir, "management.token")
	if e != nil {
		return errContract
	}
	consoleSecret, e := token(consoleDir, "console.token")
	if e != nil || consoleSecret == coreSecret {
		return errContract
	}
	core, e := start(ctx, config.Core, "Development API listening on ", "serve", "--development", "--state-dir", coreDir, "--listen", "127.0.0.1:0")
	if e != nil {
		return errContract
	}
	defer func() {
		if core != nil {
			core.kill()
		}
	}()
	apiClient := newClient(core.endpoint, coreSecret, false)
	apiClient.secrets = append(apiClient.secrets, consoleSecret)
	coreContext := ""
	nativeRead := func() (object, error) {
		select {
		case <-core.done:
			return nil, errContract
		default:
		}
		same, err := token(coreDir, "management.token")
		if err != nil || same != coreSecret {
			return nil, errContract
		}
		v, err := s.wait(apiClient)
		if err != nil {
			return nil, errContract
		}
		selected := generation(v)
		contextID := strings.Split(selected, ".")[0]
		if coreContext != "" && contextID != coreContext {
			return nil, errContract
		}
		coreContext = contextID
		p, err := api(apiClient, ctx, "/api/v1/observations/current/interfaces?generation="+url.QueryEscape(selected)+"&limit=500", 200)
		if err != nil {
			return nil, errContract
		}
		rows, next, err := page(p, "interfaces", selected)
		if err != nil || next != "" || !s.nativeFacts(v, rows) {
			return nil, errContract
		}
		cli, err := s.cli(coreDir, core.endpoint, true, "--generation", selected, "current")
		if err != nil || !summary(cli) || generation(cli) != selected || !reflect.DeepEqual(obj(v["os"])["facts"], obj(cli["os"])["facts"]) {
			return nil, errContract
		}
		return v, nil
	}
	initial, e := nativeRead()
	if e != nil {
		return errContract
	}
	var console *service
	defer func() {
		if console != nil {
			console.kill()
		}
	}()
	launch := func(endpoint string) error {
		var err error
		console, err = start(ctx, config.Console, "Development Console listening on ", "serve", "--development", "--state-dir", consoleDir, "--core-state-dir", coreDir, "--core-endpoint", core.endpoint, "--listen", endpoint)
		return err
	}
	if launch("127.0.0.1:0") != nil {
		return errContract
	}
	endpoint := console.endpoint
	browser := newClient(endpoint, "", true)
	browser.secrets = []string{coreSecret, consoleSecret}
	if _, e = s.login(browser, consoleSecret); e != nil {
		return errContract
	}
	selectedHTML := func(v object) error {
		r, err := browser.get(ctx, "/?generation="+url.QueryEscape(generation(v)))
		if err != nil || r.status != 200 || htmlGeneration(r.body) != generation(v) || !safeHTMLScripts(r.body) {
			return errContract
		}
		return nil
	}
	if selectedHTML(initial) != nil {
		return errContract
	}
	anonymous := newClient(endpoint, "", false)
	r, e := anonymous.get(ctx, "/")
	if e != nil || r.status != 303 || r.header.Get("Location") != "/login" {
		return errContract
	}
	sessionURL, _ := url.Parse(browser.base)
	beforeSession := ""
	for _, cookie := range browser.http.Jar.Cookies(sessionURL) {
		if cookie.Name == "arxwall_session" {
			beforeSession = cookie.Value
		}
	}
	if beforeSession == "" {
		return errContract
	}
	emit := func(stage string, checks ...string) error {
		return json.NewEncoder(output).Encode(CoreForwardingReceipt{1, stage, checks})
	}
	if emit("ready", "distinct-exclusive-bootstrap", "native-api-cli-selected-html", "unauthenticated-console-denied") != nil {
		return errContract
	}
	reader := bufio.NewScanner(input)
	reader.Buffer(make([]byte, 32), 64)
	if forwardingCommand(ctx, reader, "kill") != nil {
		return errContract
	}
	if console.cmd.Process.Kill() != nil {
		return errContract
	}
	select {
	case <-console.done:
	case <-ctx.Done():
		return errContract
	case <-time.After(5 * time.Second):
		return errContract
	}
	exit, ok := console.err.(*exec.ExitError)
	if !ok {
		return errContract
	}
	status, ok := exit.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		return errContract
	}
	console = nil
	listener, e := net.Listen("tcp", endpoint)
	if e != nil {
		return errContract
	}
	if listener.Close() != nil {
		return errContract
	}
	if _, e := browser.get(ctx, "/"); e == nil {
		return errContract
	}
	if _, e = nativeRead(); e != nil {
		return errContract
	}
	if emit("killed", "owned-console-sigkill-reaped", "listener-browser-unavailable", "same-core-native-api-cli") != nil {
		return errContract
	}
	if forwardingCommand(ctx, reader, "restart") != nil {
		return errContract
	}
	if launch(endpoint) != nil {
		return errContract
	}
	same, e := token(consoleDir, "console.token")
	if e != nil || same != consoleSecret {
		return errContract
	}
	r, e = browser.get(ctx, "/")
	if e != nil || r.status != 303 || r.header.Get("Location") != "/login" || htmlGeneration(r.body) != "" {
		return errContract
	}
	// A fresh login must produce a distinct session; the old cookie remains denied.
	if _, e = s.login(browser, consoleSecret); e != nil {
		return errContract
	}
	afterSession := ""
	for _, cookie := range browser.http.Jar.Cookies(sessionURL) {
		if cookie.Name == "arxwall_session" {
			afterSession = cookie.Value
		}
	}
	if afterSession == "" || afterSession == beforeSession {
		return errContract
	}
	recovered, e := nativeRead()
	if e != nil || selectedHTML(recovered) != nil {
		return errContract
	}
	old := newClient(endpoint, "", false)
	old.secrets = []string{coreSecret, consoleSecret, beforeSession}
	r, e = old.request(ctx, "GET", "/", "", map[string][]string{"Cookie": {"arxwall_session=" + beforeSession}})
	if e != nil || r.status != 303 || r.header.Get("Location") != "/login" {
		return errContract
	}
	if emit("recovered", "same-console-listener-credential", "old-session-denied-new-login", "same-core-native-api-cli-selected-html") != nil {
		return errContract
	}
	if forwardingCommand(ctx, reader, "stop") != nil {
		return errContract
	}
	if _, e = nativeRead(); e != nil {
		return errContract
	}
	if console.stop() != nil {
		return errContract
	}
	console = nil
	if core.stop() != nil {
		return errContract
	}
	core = nil
	if os.RemoveAll(directory) != nil {
		return errContract
	}
	return emit("stopped", "owned-console-core-clean-exits", "listeners-released", "private-state-removed")
}
