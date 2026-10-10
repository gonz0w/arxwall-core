// SPDX-License-Identifier: BSD-3-Clause
// Disposable root fixture controller. Product Core and CLI run as UID/GID 65534.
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

var failure = errors.New("native rule composition assertion failed")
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
		c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534, Groups: []uint32{}}}
	}
	return c.Output()
}

type owned struct {
	cmd      *exec.Cmd
	done     chan error
	endpoint string
	stopped  bool
}

func start(ctx context.Context, user bool, binary string, args ...string) (*owned, error) {
	c := exec.CommandContext(ctx, binary, args...)
	c.Env = environment()
	c.Stderr = io.Discard
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if user {
		c.SysProcAttr.Credential = &syscall.Credential{Uid: 65534, Gid: 65534, Groups: []uint32{}}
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
	if p == nil || p.stopped {
		return nil
	}
	p.stopped = true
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
		if err == nil && text(obj(v["observation"])["generation"]) != old && obj(v["pf_rules"])["state"] == state && obj(v["pf_rules"])["latest_status"] == status && obj(v["observation"])["collecting"] == false {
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

const fixture = "/home/arxwall-rule-observations/"
const socket = "/home/arxwall-listener-socket/read.sock"
const mark = "/home/arxwall-listener-state/dispatch.state"
const image = "/home/arxwall-listener-bin/arxwall-rule-read"
const resource = "/api/v1/observations/current/pf-rules"

var counterKeys = []string{"evaluations", "packets_in", "bytes_in", "packets_out", "bytes_out", "state_creations"}

func equal(a, b any) bool        { x, _ := json.Marshal(a); y, _ := json.Marshal(b); return bytes.Equal(x, y) }
func generation(v object) string { return text(obj(v["observation"])["generation"]) }
func journal(want string) bool {
	data, err := os.ReadFile(mark)
	return err == nil && string(data) == want
}
func listener(ctx context.Context) (*owned, error) {
	p, err := start(ctx, false, "/home/arxwall-listener-fixtures/listener")
	if err != nil {
		return nil, err
	}
	until := time.Now().Add(5 * time.Second)
	for time.Now().Before(until) {
		info, err := os.Lstat(socket)
		if err == nil && info.Mode()&os.ModeSocket != 0 && info.Mode().Perm() == 0660 {
			return p, nil
		}
		select {
		case <-ctx.Done():
			p.stop()
			return nil, failure
		case <-time.After(10 * time.Millisecond):
		}
	}
	p.stop()
	return nil, failure
}
func rows(v object) ([]any, error) {
	p := obj(v["page"])
	r, ok := p["items"].([]any)
	if !ok || p["total"] != json.Number("3") || len(r) != 3 || v["scope"] != "main-labelled-only" || v["scanned"] != json.Number("5") {
		return nil, failure
	}
	return r, nil
}
func oracle(ctx context.Context) ([]object, error) {
	result := []object{}
	for _, nr := range []int{1, 2, 3} {
		data, err := command(ctx, false, "/sbin/pfctl", "-R", strconv.Itoa(nr), "-s", "labels")
		if err != nil {
			return nil, failure
		}
		found := 0
		for _, line := range strings.Split(string(data), "\n") {
			f := strings.Fields(line)
			if len(f) < 9 {
				continue
			}
			label := strings.Join(f[:len(f)-8], " ")
			if label != "echo traffic" && label != "same label" {
				continue
			}
			n := make([]uint64, 8)
			for i, s := range f[len(f)-8:] {
				n[i], err = strconv.ParseUint(s, 10, 64)
				if err != nil {
					return nil, failure
				}
			}
			if n[1] != n[3]+n[5] || n[2] != n[4]+n[6] {
				return nil, failure
			}
			row := object{"number": json.Number(strconv.Itoa(nr)), "label": label}
			for i, index := range []int{0, 3, 4, 5, 6, 7} {
				row[counterKeys[i]] = strconv.FormatUint(n[index], 10)
			}
			result = append(result, row)
			found++
		}
		if found != 1 {
			return nil, failure
		}
	}
	return result, nil
}
func sameRead(a, b object) bool {
	for _, k := range []string{"section", "scope", "scanned", "page"} {
		if !equal(a[k], b[k]) {
			return false
		}
	}
	return generation(a) == generation(b)
}
func selected(ctx context.Context, c *client, id string) (object, error) {
	return c.read(ctx, resource+"?generation="+url.QueryEscape(id), 200)
}
func compareCLI(ctx context.Context, c *client, state string, v object) error {
	data, err := command(ctx, true, fixture+"arxwallctl", "--state-dir", state, "--endpoint", strings.TrimPrefix(c.base, "http://"), "--generation", generation(v), "pf-rules")
	cli, e := decode(data)
	if err != nil || e != nil || !sameRead(v, cli) {
		return failure
	}
	return nil
}
func pages(ctx context.Context, c *client, v object) error {
	target := resource + "?generation=" + url.QueryEscape(generation(v)) + "&limit=1"
	all := []any{}
	for i := 0; i < 3; i++ {
		page, err := c.read(ctx, target, 200)
		if err != nil || generation(page) != generation(v) {
			return failure
		}
		p := obj(page["page"])
		items, ok := p["items"].([]any)
		if !ok || len(items) != 1 || p["offset"] != json.Number(strconv.Itoa(i)) {
			return failure
		}
		all = append(all, items...)
		if i == 2 {
			if p["next_cursor"] != nil {
				return failure
			}
		} else {
			cursor := text(p["next_cursor"])
			if cursor == "" {
				return failure
			}
			target = resource + "?cursor=" + url.QueryEscape(cursor)
		}
	}
	original, err := rows(v)
	if err != nil || !equal(all, original) {
		return failure
	}
	return nil
}

// Management HTTP itself evaluates loopback rules. A separately timed native
// read must lie between independent monotonic before/after totals, not equal both.
func withinOracle(before []object, actual []any, after []object) bool {
	if len(before) != len(actual) || len(after) != len(actual) {
		return false
	}
	for i, value := range actual {
		row := obj(value)
		if !equal(row["number"], before[i]["number"]) || !equal(row["number"], after[i]["number"]) ||
			row["label"] != before[i]["label"] || row["label"] != after[i]["label"] {
			return false
		}
		for _, key := range counterKeys {
			low, e1 := strconv.ParseUint(text(before[i][key]), 10, 64)
			got, e2 := strconv.ParseUint(text(row[key]), 10, 64)
			high, e3 := strconv.ParseUint(text(after[i][key]), 10, 64)
			if e1 != nil || e2 != nil || e3 != nil || low > got || got > high {
				return false
			}
		}
	}
	return true
}
func stable(ctx context.Context, c *client, old string) (object, error) {
	for i := 0; i < 4; i++ {
		before, err := oracle(ctx)
		if err != nil || c.refresh(ctx) != nil {
			return nil, failure
		}
		summary, err := c.wait(ctx, old, "ready", "ready")
		if err != nil {
			return nil, err
		}
		id := generation(summary)
		page, err := selected(ctx, c, id)
		if err != nil {
			return nil, err
		}
		after, err := oracle(ctx)
		if err != nil {
			return nil, err
		}
		r, err := rows(page)
		if err != nil {
			return nil, err
		}
		if withinOracle(before, r, after) {
			return page, nil
		}
		old = id
	}
	return nil, failure
}
func run(ctx context.Context) error {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return failure
	}
	stage = "fixture-reconciliation"
	// Prior native groups have reconciled all workers and left a clean stopped
	// listener. Verify the dedicated identity is absent before fixture-only removal.
	data, err := command(ctx, false, "/bin/ps", "-ax", "-o", "uid=")
	if err != nil {
		return failure
	}
	for _, line := range strings.Fields(string(data)) {
		if line == "32765" {
			return failure
		}
	}
	if !journal("") || os.Remove(socket) != nil {
		return failure
	}
	state, err := os.MkdirTemp("/tmp", "arx-rule-state-")
	if err != nil {
		return failure
	}
	defer os.RemoveAll(state)
	if os.Chown(state, 65534, 65534) != nil || os.Chmod(state, 0700) != nil {
		return failure
	}
	if _, err = command(ctx, true, fixture+"arxwall-core", "init", "--state-dir", state); err != nil {
		return failure
	}
	h, err := listener(ctx)
	if err != nil {
		return failure
	}
	defer func() {
		if h != nil {
			_ = h.stop()
		}
	}()
	core, err := start(ctx, true, fixture+"arxwall-core", "serve", "--development", "--state-dir", state, "--listen", "127.0.0.1:0", "--pf-rules")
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
	stage = "first-native-read"
	summary, err := c.wait(ctx, "", "ready", "ready")
	if err != nil {
		return err
	}
	stage = "oracle-interval"
	first, err := stable(ctx, c, generation(summary))
	if err != nil {
		return failure
	}
	stage = "oracle-cli"
	if compareCLI(ctx, c, state, first) != nil {
		return failure
	}
	stage = "oracle-pages"
	if pages(ctx, c, first) != nil {
		return failure
	}
	status, err := c.read(ctx, "/api/v1/status", 200)
	if err != nil || obj(status["implemented"])["pf_rules"] != true || obj(status["implemented"])["pf"] != false {
		return failure
	}
	summary, err = c.read(ctx, "/api/v1/observations/current?generation="+url.QueryEscape(generation(first)), 200)
	if err != nil || !equal(obj(summary["pf_rules"])["scope"], first["scope"]) || obj(summary["pf_rules"])["count"] != json.Number("3") {
		return failure
	}
	fmt.Println("RULE-VIEW-04 actual listener/cache/API/CLI and independent numbered pfctl counters matched")
	stage = "cached-pages"
	for i := 0; i < 20; i++ {
		v, err := selected(ctx, c, generation(first))
		if err != nil || !sameRead(first, v) {
			return failure
		}
	}
	fmt.Println("RULE-VIEW-03 exact pinned pages, duplicate labels and authenticated CLI matched")
	stage = "listener-outage"
	if h.stop() != nil || !journal("") {
		return failure
	}
	h = nil
	if c.refresh(ctx) != nil {
		return failure
	}
	summary, err = c.wait(ctx, generation(first), "stale", "native-error")
	if err != nil {
		return failure
	}
	stale, err := selected(ctx, c, generation(summary))
	if err != nil || !equal(stale["page"], first["page"]) || !equal(obj(stale["section"])["facts_completed"], obj(first["section"])["facts_completed"]) || obj(summary["os"])["state"] != "ready" || compareCLI(ctx, c, state, stale) != nil {
		return failure
	}
	old, err := selected(ctx, c, generation(first))
	if err != nil || !sameRead(first, old) || !journal("") {
		return failure
	}
	stage = "explicit-listener-recovery"
	if os.Remove(socket) != nil {
		return failure
	}
	h, err = listener(ctx)
	if err != nil {
		return failure
	}
	recovered, err := stable(ctx, c, generation(stale))
	if err != nil || compareCLI(ctx, c, state, recovered) != nil {
		return failure
	}
	fmt.Println("RULE-VIEW-05 outage retained stale facts and independent inventory; explicit recovery resumed reads")
	stage = "fatal-dispatch-interlock"
	if h.stop() != nil || !journal("") {
		return failure
	}
	h = nil
	if os.Remove(socket) != nil {
		return failure
	}
	if _, err := command(ctx, false, "/usr/bin/install", "-m", "555", "/home/arxwall-listener-fixtures/child-2", image); err != nil {
		return failure
	}
	h, err = listener(ctx)
	if err != nil {
		return failure
	}
	if c.refresh(ctx) != nil {
		return failure
	}
	summary, err = c.wait(ctx, generation(recovered), "stale", "native-error")
	if err != nil {
		return failure
	}
	select {
	case err := <-h.done:
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 70 {
			return failure
		}
		h.stopped = true
	case <-time.After(5 * time.Second):
		return failure
	}
	h = nil
	if !journal("!") {
		return failure
	}
	if _, err = os.Lstat(socket); err != nil {
		return failure
	}
	fatal, err := selected(ctx, c, generation(summary))
	if err != nil || !equal(fatal["page"], recovered["page"]) || compareCLI(ctx, c, state, fatal) != nil {
		return failure
	}
	// Removal is fixture controller authority; the marker is deliberately retained.
	if os.Remove(socket) != nil {
		return failure
	}
	_, err = command(ctx, false, "/home/arxwall-listener-fixtures/listener")
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 70 || !journal("!") {
		return failure
	}
	fmt.Println("RULE-VIEW-02 failed dispatch remained stale; Core preserved interlock and restart refusal")
	stage = "core-restart-expiry"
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
	core, err = start(ctx, true, fixture+"arxwall-core", "serve", "--development", "--state-dir", state, "--listen", "127.0.0.1:0", "--pf-rules")
	if err != nil {
		return failure
	}
	c.base = "http://" + core.endpoint
	if _, err = c.read(ctx, resource+"?generation="+url.QueryEscape(generation(first)), 410); err != nil {
		return failure
	}
	summary, err = c.wait(ctx, "", "missing", "native-error")
	if err != nil {
		return failure
	}
	missing, err := selected(ctx, c, generation(summary))
	if err != nil || obj(missing["page"])["items"] != nil || missing["scope"] != nil || !journal("!") {
		return failure
	}
	if core.stop() != nil {
		return failure
	}
	core = nil
	fmt.Println("RULE-VIEW-06 Core restart expired old generations, preserved missing facts and stopped owned processes")
	return nil
}
func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if run(ctx) != nil {
		fmt.Fprintln(os.Stderr, "native rule composition failed: "+stage)
		os.Exit(1)
	}
}
