// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"reflect"
	"runtime"
	"syscall"
	"time"
)

// CoreForwardingReceipt contains assertions only, never credentials or inventory.
type CoreForwardingReceipt struct {
	Version int      `json:"version"`
	Stage   string   `json:"stage"`
	Checks  []string `json:"checks"`
}

func forwardingCommand(ctx context.Context, reader *bufio.Scanner, want string) error {
	result := make(chan bool, 1)
	go func() { result <- reader.Scan() && reader.Text() == want }()
	select {
	case ok := <-result:
		if ok {
			return nil
		}
	case <-ctx.Done():
	}
	return errContract
}

// RunCoreForwarding owns the actual unprivileged foreground Core. The host
// controller inserts independent peer traffic between the fixed acknowledgments.
// No product package, privileged helper or native mutation is imported here.
func RunCoreForwarding(ctx context.Context, config Config, input io.Reader, output io.Writer) error {
	if !config.Disposable || os.Getuid() == 0 || os.Geteuid() == 0 || !executable(config.Core) || !executable(config.Control) || config.Native && (runtime.GOOS != "openbsd" || runtime.GOARCH != "amd64") {
		return errors.New("explicit unprivileged disposable Core candidates required")
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	s := &suite{ctx: ctx, config: config}
	directory, e := os.MkdirTemp("", "arxwall-forwarding-core-")
	if e != nil {
		return errContract
	}
	defer os.RemoveAll(directory)
	if _, ok := command(ctx, config.Core, "init", "--state-dir", directory); !ok {
		return errContract
	}
	if _, ok := command(ctx, config.Core, "init", "--state-dir", directory); ok {
		return errContract
	}
	secret, e := token(directory, "management.token")
	if e != nil {
		return errContract
	}
	var core *service
	defer func() {
		if core != nil {
			core.kill()
		}
	}()
	launch := func(endpoint string) error {
		var err error
		core, err = start(ctx, config.Core, "Development API listening on ", "serve", "--development", "--state-dir", directory, "--listen", endpoint)
		return err
	}
	if launch("127.0.0.1:0") != nil {
		return errContract
	}
	endpoint := core.endpoint
	client := newClient(endpoint, secret, false)
	nativeRead := func() (object, error) {
		v, err := s.wait(client)
		if err != nil {
			return nil, errContract
		}
		selected := generation(v)
		p, err := api(client, ctx, "/api/v1/observations/current/interfaces?generation="+url.QueryEscape(selected)+"&limit=500", 200)
		if err != nil {
			return nil, errContract
		}
		rows, next, err := page(p, "interfaces", selected)
		if err != nil || next != "" || !s.nativeFacts(v, rows) {
			return nil, errContract
		}
		cli, err := s.cli(directory, endpoint, true, "--generation", selected, "current")
		if err != nil || !summary(cli) || generation(cli) != selected || !reflect.DeepEqual(obj(v["os"])["facts"], obj(cli["os"])["facts"]) {
			return nil, errContract
		}
		return v, nil
	}
	before, e := nativeRead()
	if e != nil {
		return errContract
	}
	for _, credential := range []string{"", "invalid"} {
		other := newClient(endpoint, credential, false)
		r, err := other.request(ctx, "GET", "/api/v1/status", "", http.Header{})
		if err != nil || r.status != 401 {
			return errContract
		}
	}
	emit := func(stage string, checks ...string) error {
		return json.NewEncoder(output).Encode(CoreForwardingReceipt{1, stage, checks})
	}
	if emit("ready", "exclusive-bootstrap", "native-api-cli-facts", "authentication-denials") != nil {
		return errContract
	}
	reader := bufio.NewScanner(input)
	reader.Buffer(make([]byte, 32), 64)
	if forwardingCommand(ctx, reader, "kill") != nil {
		return errContract
	}
	if core.cmd.Process.Kill() != nil {
		return errContract
	}
	select {
	case <-core.done:
	case <-ctx.Done():
		return errContract
	case <-time.After(5 * time.Second):
		return errContract
	}
	exit, ok := core.err.(*exec.ExitError)
	if !ok {
		return errContract
	}
	status, ok := exit.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		return errContract
	}
	core = nil
	listener, e := net.Listen("tcp", endpoint)
	if e != nil {
		return errContract
	}
	if listener.Close() != nil {
		return errContract
	}
	if _, e := client.get(ctx, "/api/v1/status"); e == nil {
		return errContract
	}
	data, success := command(ctx, config.Control, "--state-dir", directory, "--endpoint", endpoint, "current")
	if success || len(data) != 0 {
		return errContract
	}
	if emit("killed", "owned-core-sigkill-reaped", "listener-released", "api-cli-unavailable") != nil {
		return errContract
	}
	if forwardingCommand(ctx, reader, "restart") != nil {
		return errContract
	}
	if launch(endpoint) != nil {
		return errContract
	}
	after, e := nativeRead()
	selected := generation(before)
	if e != nil || generation(after) == selected {
		return errContract
	}
	same, e := token(directory, "management.token")
	if e != nil || same != secret {
		return errContract
	}
	expired, e := api(client, ctx, "/api/v1/observations/current?generation="+url.QueryEscape(selected), 410)
	if e != nil || obj(expired["error"])["code"] != "generation_expired" {
		return errContract
	}
	expired, e = s.cli(directory, endpoint, false, "--generation", selected, "current")
	if e != nil || obj(expired["error"])["code"] != "generation_expired" {
		return errContract
	}
	if emit("recovered", "same-listener-credential", "native-api-cli-facts", "api-cli-generation-expired") != nil {
		return errContract
	}
	if forwardingCommand(ctx, reader, "stop") != nil {
		return errContract
	}
	if core.stop() != nil {
		return errContract
	}
	core = nil
	if os.RemoveAll(directory) != nil {
		return errContract
	}
	return emit("stopped", "owned-core-clean-exit", "listener-released", "private-state-removed")
}
