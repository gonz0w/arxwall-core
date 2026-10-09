// SPDX-License-Identifier: BSD-3-Clause
// Disposable root fixture controller. Product Core and CLI run as UID/GID 32767.
// This probe imports no product packages or DTOs and prints fixed check IDs only.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var failure = errors.New("native PF composition assertion failed")
var stage = "fixture"

type object = map[string]any

func obj(v any) object  { m, _ := v.(map[string]any); return m }
func text(v any) string { s, _ := v.(string); return s }
func decode(data []byte) (object, error) {
	if len(data) > 2<<20 {
		return nil, failure
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var v object
	var extra any
	if d.Decode(&v) != nil || v["version"] != json.Number("1") || d.Decode(&extra) != io.EOF {
		return nil, failure
	}
	return v, nil
}
func environment() []string {
	return []string{"PATH=/bin:/usr/bin:/sbin:/usr/sbin", "LANG=C", "LC_ALL=C", "TZ=UTC", "GOMAXPROCS=4"}
}
func command(ctx context.Context, user bool, binary string, args ...string) ([]byte, error) {
	c := exec.CommandContext(ctx, binary, args...)
	c.Env = environment()
	c.Stderr = io.Discard
	if user {
		c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 32767, Gid: 32767, Groups: []uint32{}}}
	}
	return c.Output()
}

type owned struct {
	cmd      *exec.Cmd
	done     chan error
	endpoint string
}

func start(ctx context.Context, user bool, binary string, args ...string) (*owned, error) {
	c := exec.CommandContext(ctx, binary, args...)
	c.Env = environment()
	c.Stderr = io.Discard
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if user {
		c.SysProcAttr.Credential = &syscall.Credential{Uid: 32767, Gid: 32767, Groups: []uint32{}}
	}
	c.Cancel = func() error { return syscall.Kill(-c.Process.Pid, syscall.SIGKILL) }
	c.WaitDelay = 2 * time.Second
	stdout, err := c.StdoutPipe()
	if err != nil || c.Start() != nil {
		return nil, failure
	}
	p := &owned{cmd: c, done: make(chan error, 1)}
	go func() { p.done <- c.Wait() }()
	if user {
		line := make(chan string, 1)
		go func() { v, _ := bufio.NewReader(io.LimitReader(stdout, 256)).ReadString('\n'); line <- v }()
		select {
		case v := <-line:
			p.endpoint = strings.TrimSpace(strings.TrimPrefix(v, "Development API listening on "))
		case <-time.After(30 * time.Second):
		case <-ctx.Done():
		}
		address, err := netip.ParseAddrPort(p.endpoint)
		if err != nil || !address.Addr().Is4() || !address.Addr().IsLoopback() || address.Port() == 0 || address.String() != p.endpoint {
			p.stop()
			return nil, failure
		}
	}
	return p, nil
}
func (p *owned) stop() error {
	if p == nil {
		return nil
	}
	_ = p.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case err := <-p.done:
		return err
	case <-time.After(15 * time.Second):
		_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
		<-p.done
		return failure
	}
}
func helper(ctx context.Context, path string) (*owned, error) {
	p, err := start(ctx, false, "/home/arxwall-helper/launcher", "-test.run=^TestNativeServerChild$", "-helper-socket="+path)
	if err != nil {
		return nil, err
	}
	until := time.Now().Add(20 * time.Second)
	for time.Now().Before(until) {
		conn, err := net.DialTimeout("unixpacket", path, time.Second)
		if err == nil {
			_ = conn.SetDeadline(time.Now().Add(time.Second))
			data := make([]byte, 257)
			n, err := conn.Read(data)
			conn.Close()
			var r struct {
				Status string
				PF     any
			}
			if err == nil && json.Unmarshal(data[:n], &r) == nil && r.Status == "unauthorized" && r.PF == nil {
				return p, nil
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	p.stop()
	return nil, failure
}

type client struct {
	http        *http.Client
	base, token string
}

func (c *client) read(ctx context.Context, path string, want int) (object, error) {
	r, err := http.NewRequestWithContext(ctx, "GET", c.base+path, nil)
	if err != nil {
		return nil, failure
	}
	r.Header.Set("Authorization", "Bearer "+c.token)
	response, err := c.http.Do(r)
	if err != nil {
		return nil, failure
	}
	defer response.Body.Close()
	if response.StatusCode != want || response.Header.Get("Cache-Control") != "no-store" {
		return nil, failure
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, (2<<20)+1))
	if err != nil || bytes.Contains(data, []byte(c.token)) {
		return nil, failure
	}
	return decode(data)
}
func (c *client) refresh(ctx context.Context) error {
	r, _ := http.NewRequestWithContext(ctx, "POST", c.base+"/api/v1/refresh", nil)
	r.Header.Set("Authorization", "Bearer "+c.token)
	r.Header.Set("X-Arxwall-Request", "1")
	response, err := c.http.Do(r)
	if err != nil {
		return failure
	}
	defer response.Body.Close()
	if response.StatusCode != 202 {
		return failure
	}
	return nil
}
func (c *client) wait(ctx context.Context, old, state, status string) (object, error) {
	until := time.Now().Add(45 * time.Second)
	for time.Now().Before(until) {
		v, err := c.read(ctx, "/api/v1/observations/current", 200)
		if err == nil && text(obj(v["observation"])["generation"]) != old && obj(v["pf"])["state"] == state && obj(v["pf"])["latest_status"] == status && obj(v["observation"])["collecting"] == false {
			return v, nil
		}
		select {
		case <-ctx.Done():
			return nil, failure
		case <-time.After(50 * time.Millisecond):
		}
	}
	return nil, failure
}

type facts struct {
	enabled bool
	states  uint64
}

func pfFacts(v object) (facts, error) {
	f := obj(obj(v["pf"])["facts"])
	enabled, ok := f["enabled"].(bool)
	count, err := strconv.ParseUint(text(f["state_count"]), 10, 64)
	if !ok || err != nil || strconv.FormatUint(count, 10) != text(f["state_count"]) {
		return facts{}, failure
	}
	return facts{enabled, count}, nil
}
func oracle(ctx context.Context) (facts, error) {
	data, err := command(ctx, false, "/sbin/pfctl", "-s", "info")
	if err != nil {
		return facts{}, failure
	}
	var f facts
	enabled, states := false, false
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "Status:" {
			if enabled || fields[1] != "Enabled" && fields[1] != "Disabled" {
				return f, failure
			}
			enabled = true
			f.enabled = fields[1] == "Enabled"
		}
		if len(fields) == 3 && fields[0] == "current" && fields[1] == "entries" {
			if states {
				return f, failure
			}
			f.states, err = strconv.ParseUint(fields[2], 10, 64)
			if err != nil {
				return f, failure
			}
			states = true
		}
	}
	if !enabled || !states {
		return f, failure
	}
	return f, nil
}
func compareCLI(ctx context.Context, c *client, directory string, v object) error {
	generation := text(obj(v["observation"])["generation"])
	selected, err := c.read(ctx, "/api/v1/observations/current/pf?generation="+url.QueryEscape(generation), 200)
	if err != nil {
		return failure
	}
	if !equal(v["pf"], selected["pf"]) {
		return failure
	}
	data, err := command(ctx, true, "/home/arxwall-startup/arxwallctl", "--state-dir", directory, "--endpoint", strings.TrimPrefix(c.base, "http://"), "--generation", generation, "pf")
	cli, e := decode(data)
	if err != nil || e != nil || text(obj(cli["observation"])["generation"]) != generation || !equal(cli["pf"], v["pf"]) {
		return failure
	}
	return nil
}
func equal(a, b any) bool { x, _ := json.Marshal(a); y, _ := json.Marshal(b); return bytes.Equal(x, y) }
func stable(ctx context.Context, c *client, old string) (object, error) {
	for attempt := 0; attempt < 5; attempt++ {
		before, err := oracle(ctx)
		if err != nil {
			return nil, err
		}
		if c.refresh(ctx) != nil {
			return nil, failure
		}
		v, err := c.wait(ctx, old, "ready", "ready")
		if err != nil {
			return nil, err
		}
		after, err := oracle(ctx)
		if err != nil {
			return nil, err
		}
		actual, err := pfFacts(v)
		if err != nil {
			return nil, err
		}
		if before == after && actual == before {
			return v, nil
		}
		old = text(obj(v["observation"])["generation"])
	}
	return nil, failure
}
func run(ctx context.Context) error {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return failure
	}
	directory, err := os.MkdirTemp("/tmp", "arx-pf-")
	if err != nil {
		return failure
	}
	defer os.RemoveAll(directory)
	if os.Chown(directory, 0, 32767) != nil || os.Chmod(directory, 0710) != nil {
		return failure
	}
	state, err := os.MkdirTemp("/tmp", "arx-pf-state-")
	if err != nil {
		return failure
	}
	defer os.RemoveAll(state)
	if os.Chown(state, 32767, 32767) != nil || os.Chmod(state, 0700) != nil {
		return failure
	}
	path := filepath.Join(directory, "socket")
	h, err := helper(ctx, path)
	if err != nil {
		return failure
	}
	defer func() {
		if h != nil {
			_ = h.stop()
		}
	}()
	if _, err := command(ctx, true, "/home/arxwall-startup/arxwall-core", "init", "--state-dir", state); err != nil {
		return failure
	}
	core, err := start(ctx, true, "/home/arxwall-startup/arxwall-core", "serve", "--development", "--state-dir", state, "--listen", "127.0.0.1:0", "--pf-helper-socket", path)
	if err != nil {
		return failure
	}
	defer func() {
		if core != nil {
			_ = core.stop()
		}
	}()
	secret, err := os.ReadFile(filepath.Join(state, "management.token"))
	if err != nil || len(secret) != 44 {
		return failure
	}
	c := &client{base: "http://" + core.endpoint, token: strings.TrimSpace(string(secret)), http: &http.Client{Timeout: 6 * time.Second, Transport: &http.Transport{Proxy: nil, DisableCompression: true, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	stage = "pf-first-read"
	first, err := c.wait(ctx, "", "ready", "ready")
	if err != nil {
		return failure
	}
	initial := text(obj(first["observation"])["generation"])
	stage = "pf-independent-oracle-and-cli"
	v, err := stable(ctx, c, initial)
	if err != nil || compareCLI(ctx, c, state, v) != nil {
		return failure
	}
	first = v
	initial = text(obj(v["observation"])["generation"])
	status, err := c.read(ctx, "/api/v1/status", 200)
	if err != nil || obj(status["implemented"])["pf"] != true {
		return failure
	}
	stage = "pf-cached-reads"
	for i := 0; i < 20; i++ {
		cached, err := c.read(ctx, "/api/v1/observations/current/pf?generation="+url.QueryEscape(initial), 200)
		if err != nil || !equal(cached["pf"], first["pf"]) {
			return failure
		}
	}
	fmt.Println("pf-native-oracle-api-cli-and-cached-reads")
	// Stop only the helper process owned by this disposable fixture. Core remains.
	_ = h.stop()
	h = nil
	stage = "pf-helper-outage"
	if c.refresh(ctx) != nil {
		return failure
	}
	stale, err := c.wait(ctx, initial, "stale", "native-error")
	if err != nil || !equal(obj(stale["pf"])["facts"], obj(first["pf"])["facts"]) || !equal(obj(stale["pf"])["facts_completed"], obj(first["pf"])["facts_completed"]) || compareCLI(ctx, c, state, stale) != nil {
		return failure
	}
	if obj(stale["os"])["state"] != "ready" {
		return failure
	}
	old, err := c.read(ctx, "/api/v1/observations/current/pf?generation="+url.QueryEscape(initial), 200)
	if err != nil || !equal(old["pf"], first["pf"]) {
		return failure
	}
	fmt.Println("pf-helper-outage-retains-honest-stale-generation")
	stage = "pf-helper-restart"
	if os.Remove(path) != nil {
		return failure
	}
	h, err = helper(ctx, path)
	if err != nil {
		return failure
	}
	v, err = stable(ctx, c, text(obj(stale["observation"])["generation"]))
	if err != nil || compareCLI(ctx, c, state, v) != nil {
		return failure
	}
	fmt.Println("pf-helper-restart-recovers-without-core-restart")
	stage = "pf-owned-shutdown"
	endpoint := core.endpoint
	if core.stop() != nil {
		return failure
	}
	core = nil
	l, err := net.Listen("tcp", endpoint)
	if err != nil {
		return failure
	}
	l.Close()
	_ = h.stop()
	h = nil
	fmt.Println("pf-composition-owned-process-and-listener-shutdown")
	return nil
}
func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if run(ctx) != nil {
		fmt.Fprintln(os.Stderr, "native PF composition failed: "+stage)
		os.Exit(1)
	}
}
