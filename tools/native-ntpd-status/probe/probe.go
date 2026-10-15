// SPDX-License-Identifier: BSD-3-Clause
// Owned disposable supervisor. All product behavior is read through public HTTP
// and CLI; no Core internal imports, native decoder, or discovery-based signals.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const base = "/home/arxwall-ntpd-status"
const socket = "/var/run/arxwall-ntpd-status/read.sock"
const fakeSocket = "/var/run/arxwall-ntpd-synthetic.sock"

var failure = errors.New("native ntpd composition assertion")
var phase = "entry"

type assertion int

func need(ok bool) {
	if !ok {
		_, _, line, _ := runtime.Caller(1)
		panic(assertion(line))
	}
}

type bounded struct {
	mu   sync.Mutex
	data []byte
}

func (b *bounded) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.data)+len(p) > 16384 {
		return 0, failure
	}
	b.data = append(b.data, p...)
	return len(p), nil
}
func (b *bounded) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(append([]byte{}, b.data...))
}

type child struct {
	cmd  *exec.Cmd
	done chan struct{}
	err  error
	out  bounded
}

func launch(path string, credential *syscall.Credential, args ...string) *child {
	c := &child{cmd: exec.Command(path, args...), done: make(chan struct{})}
	c.cmd.Env = []string{"PATH=/bin:/sbin:/usr/bin:/usr/sbin", "LANG=C", "LC_ALL=C"}
	c.cmd.Stdout = &c.out
	c.cmd.Stderr = io.Discard
	c.cmd.SysProcAttr = &syscall.SysProcAttr{Credential: credential}
	need(c.cmd.Start() == nil)
	go func() { c.err = c.cmd.Wait(); close(c.done) }()
	return c
}
func (c *child) exited() bool {
	select {
	case <-c.done:
		return true
	default:
		return false
	}
}
func (c *child) wait(limit time.Duration) error {
	select {
	case <-c.done:
		return c.err
	case <-time.After(limit):
		return failure
	}
}
func (c *child) stop(signal os.Signal) {
	if c == nil {
		return
	}
	if !c.exited() {
		_ = c.cmd.Process.Signal(signal)
	}
	if c.wait(5*time.Second) == failure {
		_ = c.cmd.Process.Kill()
		need(c.wait(5*time.Second) != failure)
	}
}
func credential(uid, gid uint32) *syscall.Credential {
	return &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{}}
}
func output(path string, cred *syscall.Credential, args ...string) ([]byte, error) {
	c := launch(path, cred, args...)
	defer c.stop(syscall.SIGKILL)
	err := c.wait(30 * time.Second)
	return []byte(c.out.String()), err
}
func object(b []byte) map[string]any {
	var v map[string]any
	need(len(b) <= 16384 && json.Unmarshal(b, &v) == nil && v["version"] == float64(1))
	return v
}
func kernel(c *child) map[string]any {
	b, err := output(base+"/kernel-oracle", nil, strconv.Itoa(c.cmd.Process.Pid))
	need(err == nil)
	return object(b)
}
func census(count int, c *child) {
	b, err := output(base+"/kernel-oracle", nil, "census")
	need(err == nil)
	v := object(b)
	need(v["count"] == float64(count))
	if c != nil {
		need(v["only_pid"] == float64(c.cmd.Process.Pid))
	}
}
func profile(v map[string]any) bool {
	ids, ok := v["ids"].([]any)
	if !ok || len(ids) != 6 {
		return false
	}
	for _, id := range ids {
		if id != float64(32764) {
			return false
		}
	}
	promises, ok := v["promises"].([]any)
	return ok && len(promises) == 2 && promises[0] == "stdio" && promises[1] == "unix" && v["group_count"] == float64(0) && v["pledged"] == true && v["unknown_promises"] == false && v["unveil_active"] == true && v["unveil_locked"] == true && v["live"] == true
}
func waitReady(c *child) {
	until := time.Now().Add(8 * time.Second)
	for time.Now().Before(until) {
		need(!c.exited())
		if info, err := os.Lstat(socket); err == nil && info.Mode()&os.ModeSocket != 0 && profile(kernel(c)) {
			census(1, c)
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	need(false)
}
func startHelper(path string) *child {
	census(0, nil)
	c := launch(path, nil)
	ready := false
	defer func() {
		if !ready {
			c.stop(syscall.SIGKILL)
		}
	}()
	waitReady(c)
	ready = true
	return c
}
func waitFake(c *child) {
	until := time.Now().Add(5 * time.Second)
	for time.Now().Before(until) {
		need(!c.exited())
		if strings.Contains(c.out.String(), "READY synthetic-daemon\n") {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	need(false)
}
func inode(path string) os.FileInfo {
	i, err := os.Lstat(path)
	need(err == nil)
	s, ok := i.Sys().(*syscall.Stat_t)
	need(ok && i.Mode()&os.ModeSocket != 0 && s.Uid == 0 && s.Nlink == 1 && i.Mode().Perm() == 0660)
	return i
}
func removeDead(path string, before os.FileInfo) {
	after := inode(path)
	a := after.Sys().(*syscall.Stat_t)
	b := before.Sys().(*syscall.Stat_t)
	need(a.Dev == b.Dev && a.Ino == b.Ino && a.Gid == b.Gid && a.Mode == b.Mode)
	need(os.Remove(path) == nil)
}
func descriptors(c *child) int {
	data, err := output("/usr/bin/fstat", nil, "-p", strconv.Itoa(c.cmd.Process.Pid))
	need(err == nil)
	return descriptorCount(data)
}

// OpenBSD fstat appends '*' directly to a socket's FD field. Parse that
// release formatter, not arbitrary numeric-looking columns.
func descriptorCount(data []byte) int {
	rows := strings.Split(string(data), "\n")
	if len(rows) >= 128 || len(rows) == 0 {
		return -1
	}
	header := strings.Fields(rows[0])
	if len(header) < 4 || strings.Join(header[:4], " ") != "USER CMD PID FD" {
		return -1
	}
	var seen [16]bool
	count := 0
	for _, line := range rows[1:] {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) < 4 {
			return -1
		}
		switch fields[3] {
		case "wd", "root", "text", "tr":
			continue
		}
		token := strings.TrimSuffix(fields[3], "*")
		fd, err := strconv.Atoi(token)
		if err != nil || fd < 0 || fd >= len(seen) || token != strconv.Itoa(fd) || seen[fd] {
			return -1
		}
		seen[fd] = true
		count++
	}
	return count
}
func privateRead(mode string, uid, gid uint32) []byte {
	cred := credential(uid, gid)
	if uid == 65534 && gid == 65533 {
		// Reach the protected socket while preserving the wrong primary GID.
		cred.Groups = []uint32{65534}
	}
	b, err := output(base+"/request", cred, mode)
	need(err == nil)
	return bytes.TrimSpace(b)
}
func singleRequest(mode string) {
	if mode == "rate" {
		singleRequest("read")
		singleRequest("read")
		return
	}
	conn, err := net.DialTimeout("unix", socket, time.Second)
	need(err == nil)
	defer conn.Close()
	unix := conn.(*net.UnixConn)
	need(unix.SetDeadline(time.Now().Add(1500*time.Millisecond)) == nil)
	data := []byte("AXNT\x01\x01\x00\x00")
	if mode == "bad-frame" {
		data[5] = 2
	}
	if mode == "extra" {
		data = append(data, '!')
	}
	if mode == "truncated" {
		data = data[:7]
	}
	if mode == "rights" {
		file, e := os.Open("/dev/null")
		need(e == nil)
		defer file.Close()
		n, _, e := unix.WriteMsgUnix(data, syscall.UnixRights(int(file.Fd())), nil)
		need(e == nil && n == len(data))
		fmt.Println("SENT_RIGHTS 1")
		_ = unix.CloseWrite()
	} else {
		_, _ = unix.Write(data)
		if mode != "missing-eof" {
			_ = unix.CloseWrite()
		}
	}
	reply, err := io.ReadAll(io.LimitReader(unix, 9))
	if mode == "read" {
		if len(reply) == 0 {
			fmt.Println("REFUSED")
			return
		}
		need(err == nil && len(reply) == 8 && string(reply[:5]) == "AXNS\x01" && reply[5] <= 2 && reply[6] == 0 && reply[7] == 0)
		fmt.Printf("RESULT %d\n", reply[5])
	} else {
		need(len(reply) == 0)
		fmt.Println("REFUSED")
	}
}

type core struct {
	*child
	directory, endpoint, token string
}

func startCore() *core {
	dir, err := os.MkdirTemp(base, "state-")
	need(err == nil)
	need(os.Chmod(dir, 0700) == nil && os.Chown(dir, 65534, 65534) == nil)
	b, err := output("/home/arxwall-startup/arxwall-core", credential(65534, 65534), "init", "--state-dir", dir)
	need(err == nil && bytes.Contains(b, []byte("credential created")))
	c := launch("/home/arxwall-startup/arxwall-core", credential(65534, 65534), "serve", "--development", "--state-dir", dir, "--listen", "127.0.0.1:0", "--ntpd-status")
	result := &core{child: c, directory: dir}
	until := time.Now().Add(10 * time.Second)
	for time.Now().Before(until) {
		need(!c.exited())
		line := c.out.String()
		if strings.HasPrefix(line, "Development API listening on ") {
			result.endpoint = strings.TrimSpace(strings.TrimPrefix(line, "Development API listening on "))
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	need(result.endpoint != "")
	token, err := os.ReadFile(dir + "/management.token")
	need(err == nil)
	result.token = strings.TrimSpace(string(token))
	return result
}
func (c *core) close() {
	c.stop(syscall.SIGTERM)
	need(c.err == nil)
	need(os.RemoveAll(c.directory) == nil)
}
func (c *core) get(path string) (int, map[string]any) {
	req, err := http.NewRequest("GET", "http://"+c.endpoint+path, nil)
	need(err == nil)
	req.Header.Set("Authorization", "Bearer "+c.token)
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	r, err := client.Do(req)
	need(err == nil)
	defer r.Body.Close()
	b, err := io.ReadAll(io.LimitReader(r.Body, 16385))
	need(err == nil)
	return r.StatusCode, object(b)
}

const resource = "/api/v1/observations/current/service-checks"

func (c *core) read() map[string]any {
	until := time.Now().Add(25 * time.Second)
	for time.Now().Before(until) {
		code, v := c.get(resource)
		if code == 200 {
			return v
		}
		need(code == 503 && v["error"].(map[string]any)["code"] == "observation_pending")
		time.Sleep(50 * time.Millisecond)
	}
	need(false)
	return nil
}
func generation(v map[string]any) string {
	return v["observation"].(map[string]any)["generation"].(string)
}
func section(v map[string]any) map[string]any { return v["section"].(map[string]any) }
func result(v map[string]any) string {
	checks := v["checks"].([]any)
	need(len(checks) == 1)
	check := checks[0].(map[string]any)
	need(check["id"] == "ntpd.clock-synchronized" && check["service"] == "ntpd")
	return check["result"].(string)
}
func (c *core) refresh() map[string]any {
	baseline := generation(c.read())
	trigger := time.Now().UTC()
	req, err := http.NewRequest("POST", "http://"+c.endpoint+"/api/v1/refresh", nil)
	need(err == nil)
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("X-Arxwall-Request", "1")
	r, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	need(err == nil)
	b, _ := io.ReadAll(io.LimitReader(r.Body, 1024))
	r.Body.Close()
	need(r.StatusCode == 202)
	reply := object(b)
	need(reply["result"] == "scheduled" || reply["result"] == "coalesced")
	until := time.Now().Add(35 * time.Second)
	for time.Now().Before(until) {
		current := c.read()
		attempt, err := time.Parse(time.RFC3339Nano, section(current)["attempt_started"].(string))
		need(err == nil)
		if generation(current) != baseline && !attempt.Before(trigger) {
			return current
		}
		time.Sleep(50 * time.Millisecond)
	}
	need(false)
	return nil
}
func (c *core) parity(v map[string]any) {
	code, pinned := c.get(resource + "?generation=" + generation(v))
	need(code == 200)
	b, err := output("/home/arxwall-startup/arxwallctl", credential(65534, 65534), "--state-dir", c.directory, "--endpoint", c.endpoint, "--generation", generation(v), "service-checks")
	need(err == nil)
	cli := object(b)
	for _, key := range []string{"as_of", "collecting", "stopped"} {
		delete(cli["observation"].(map[string]any), key)
		delete(pinned["observation"].(map[string]any), key)
	}
	a, _ := json.Marshal(cli)
	d, _ := json.Marshal(pinned)
	need(bytes.Equal(a, d))
}
func stale(previous, current map[string]any, status string) {
	a, b := section(previous), section(current)
	need(b["state"] == "stale" && b["latest_status"] == status && b["count"] == float64(1) && b["facts_started"] == a["facts_started"] && b["facts_completed"] == a["facts_completed"] && result(current) == result(previous))
}
func legacy(c *core) {
	code, v := c.get("/api/v1/observations/current/services")
	need(code == 200)
	for _, item := range v["items"].([]any) {
		row := item.(map[string]any)
		need(row["health"] == "unknown" && row["enabled"] == "unknown")
	}
	code, v = c.get("/api/v1/status")
	need(code == 200)
	_, added := v["implemented"].(map[string]any)["service_checks"]
	need(!added)
}
func actual() {
	phase = "real-startup-profile"
	h := startHelper("/usr/libexec/arxwall-ntpd-status")
	defer h.stop(syscall.SIGKILL)
	sock := inode(socket)
	need(descriptors(h) == 5)
	phase = "wrong-caller-and-frame"
	need(string(privateRead("read", 0, 0)) == "REFUSED")
	need(string(privateRead("read", 65534, 65533)) == "REFUSED")
	for _, mode := range []string{"bad-frame", "extra", "truncated", "missing-eof"} {
		need(string(privateRead(mode, 65534, 65534)) == "REFUSED")
	}
	phase = "fixed-read-rate"
	rate := string(privateRead("rate", 65534, 65534))
	need(rate == "RESULT 0\nRESULT 2" || rate == "RESULT 1\nRESULT 2")
	time.Sleep(1100 * time.Millisecond)
	phase = "real-api-cli"
	c := startCore()
	defer c.close()
	first := c.read()
	need(section(first)["state"] == "ready" && section(first)["latest_status"] == "ready" && result(first) != "unknown")
	c.parity(first)
	legacy(c)
	fmt.Println("PASS real-profile-admission-native-api-cli")
	phase = "cached-load"
	id := generation(first)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 8 {
				code, v := c.get(resource + "?generation=" + id)
				need(code == 200 && generation(v) == id && result(v) == result(first))
			}
		})
	}
	wg.Wait()
	beforePause := c.idle()
	need(descriptors(h) == 5 && profile(kernel(h)))
	fmt.Println("PASS cached-concurrent-pinned-reads")
	phase = "owned-stop-timeout"
	need(h.cmd.Process.Signal(syscall.SIGSTOP) == nil)
	time.Sleep(100 * time.Millisecond)
	timed := c.refresh()
	stale(beforePause, timed, "timeout")
	c.parity(timed)
	need(h.cmd.Process.Signal(syscall.SIGCONT) == nil)
	time.Sleep(2 * time.Second)
	phase = "resumed-recovery"
	recovered := c.refresh()
	need(section(recovered)["state"] == "ready" && result(recovered) == result(first))
	c.parity(recovered)
	fmt.Println("PASS client-timeout-stale-and-resume")
	phase = "owned-kill-retained-interlock"
	beforeKill := c.idle()
	h.stop(syscall.SIGKILL)
	need(h.exited())
	census(0, nil)
	lost := c.refresh()
	stale(beforeKill, lost, "native-error")
	c.parity(lost)
	refused := launch("/usr/libexec/arxwall-ntpd-status", nil)
	need(refused.wait(5*time.Second) != nil && refused.exited())
	census(0, nil)
	phase = "explicit-restart"
	removeDead(socket, sock)
	h = startHelper("/usr/libexec/arxwall-ntpd-status")
	defer h.stop(syscall.SIGKILL)
	newSock := inode(socket)
	restored := c.refresh()
	need(section(restored)["state"] == "ready" && result(restored) == result(first))
	c.parity(restored)
	phase = "graceful-stop"
	h.stop(syscall.SIGTERM)
	need(h.err == nil)
	census(0, nil)
	removeDead(socket, newSock)
	fmt.Println("PASS kill-interlock-explicit-restart-same-core")
	fmt.Printf("{\"version\":1,\"native_result\":%q,\"cached_reads\":64,\"idle_descriptors\":5}\n", result(first))
}
func synthetic() {
	for _, kind := range []string{"wrong-operation", "wrong-length", "duplicate", "eof", "stall", "rights"} {
		phase = "synthetic-" + kind
		f := launch(base+"/fixture", nil, "flaky-"+kind)
		waitFake(f)
		fake := inode(fakeSocket)
		h := startHelper(base + "/reader-fixture")
		sock := inode(socket)
		c := startCore()
		first := c.read()
		need(section(first)["state"] == "ready" && result(first) == "satisfied")
		c.parity(first)
		time.Sleep(1100 * time.Millisecond)
		broken := c.refresh()
		stale(first, broken, "native-error")
		c.parity(broken)
		need(h.wait(5*time.Second) != nil && h.exited())
		census(0, nil)
		f.stop(syscall.SIGTERM)
		if kind == "rights" {
			need(strings.Count(f.out.String(), "SENT_RIGHTS 1\n") == 1)
		}
		c.close()
		removeDead(socket, sock)
		removeDead(fakeSocket, fake)
		fmt.Println("PASS synthetic-native-" + kind + "-stale-fail-stop")
	}
	phase = "actual-caller-rights"
	f := launch(base+"/fixture", nil, "synced")
	waitFake(f)
	fake := inode(fakeSocket)
	h := startHelper(base + "/reader-fixture")
	sock := inode(socket)
	b := privateRead("rights", 65534, 65534)
	need(string(b) == "SENT_RIGHTS 1\nREFUSED")
	if h.wait(time.Second) == failure {
		// The kernel may refuse recvfd without killing the process. The
		// completed refusal must then leave the same confined idle reader.
		need(profile(kernel(h)) && descriptors(h) == 5)
		h.stop(syscall.SIGTERM)
		need(h.err == nil)
	} else {
		need(h.exited() && h.err != nil)
	}
	census(0, nil)
	f.stop(syscall.SIGTERM)
	need(!strings.Contains(f.out.String(), "NATIVE_REQUEST"))
	removeDead(socket, sock)
	removeDead(fakeSocket, fake)
	fmt.Println("PASS actually-sent-caller-right-refused")
}
func main() {
	defer func() {
		if value := recover(); value != nil {
			fmt.Fprintln(os.Stderr, "FAIL "+phase)
			if line, ok := value.(assertion); ok {
				fmt.Fprintf(os.Stderr, "assertion line %d\n", line)
			}
			os.Exit(1)
		}
	}()
	if len(os.Args) == 2 {
		singleRequest(os.Args[1])
		return
	}
	need(len(os.Args) == 1 && os.Getuid() == 0 && os.Geteuid() == 0)
	census(0, nil)
	actual()
	startupRefusals()
	coreIdentityRefusals()
	synthetic()
	census(0, nil)
	fmt.Println("PASS owned-cleanup-no-helper-survivors")
}

func startupRefusals() {
	for _, kind := range []string{"existing-file", "existing-symlink", "writable-directory", "directory-group", "native-mode", "native-owner", "image-mode", "image-owner"} {
		phase = "startup-refusal-" + kind
		f := launch(base+"/fixture", nil, "synced")
		waitFake(f)
		fake := inode(fakeSocket)
		switch kind {
		case "existing-file":
			need(os.WriteFile(socket, []byte("owned-fixture"), 0600) == nil)
		case "existing-symlink":
			need(os.Symlink("/var/empty", socket) == nil)
		case "writable-directory":
			need(os.Chmod("/var/run/arxwall-ntpd-status", 0770) == nil)
		case "directory-group":
			need(os.Chown("/var/run/arxwall-ntpd-status", 0, 65533) == nil)
		case "native-mode":
			need(os.Chmod(fakeSocket, 0666) == nil)
		case "native-owner":
			need(os.Chown(fakeSocket, 65534, 0) == nil)
		case "image-mode":
			need(os.Chmod("/usr/libexec/arxwall-ntpd-status", 0777) == nil)
		case "image-owner":
			need(os.Chown("/usr/libexec/arxwall-ntpd-status", 65534, 0) == nil)
		}
		rejected := launch(base+"/reader-fixture", nil)
		need(rejected.wait(5*time.Second) != nil && rejected.exited())
		census(0, nil)
		// Restore only separately owned synthetic fixture faults after refusal.
		switch kind {
		case "existing-file", "existing-symlink":
			need(os.Remove(socket) == nil)
		case "writable-directory":
			need(os.Chmod("/var/run/arxwall-ntpd-status", 0710) == nil)
		case "directory-group":
			need(os.Chown("/var/run/arxwall-ntpd-status", 0, 65534) == nil)
		case "native-mode":
			need(os.Chmod(fakeSocket, 0660) == nil)
		case "native-owner":
			need(os.Chown(fakeSocket, 0, 0) == nil)
		case "image-mode":
			need(os.Chmod("/usr/libexec/arxwall-ntpd-status", 0555) == nil)
		case "image-owner":
			need(os.Chown("/usr/libexec/arxwall-ntpd-status", 0, 0) == nil)
		}
		f.stop(syscall.SIGTERM)
		need(!strings.Contains(f.out.String(), "NATIVE_REQUEST"))
		removeDead(fakeSocket, fake)
	}
	fmt.Println("PASS synthetic-startup-refusals")
}
func coreIdentityRefusals() {
	for _, identity := range []*syscall.Credential{credential(65534, 65533), {Uid: 65534, Gid: 65534, Groups: []uint32{65534}}, credential(32765, 32765)} {
		phase = "core-identity-refusal"
		dir, err := os.MkdirTemp(base, "identity-")
		need(err == nil)
		need(os.Chmod(dir, 0700) == nil && os.Chown(dir, int(identity.Uid), int(identity.Uid)) == nil)
		_, err = output("/home/arxwall-startup/arxwall-core", credential(identity.Uid, identity.Uid), "init", "--state-dir", dir)
		need(err == nil)
		b, err := output("/home/arxwall-startup/arxwall-core", identity, "serve", "--development", "--state-dir", dir, "--listen", "127.0.0.1:0", "--ntpd-status")
		need(err != nil && len(b) == 0)
		need(os.RemoveAll(dir) == nil)
	}
	fmt.Println("PASS native-core-identity-refusals")
}

// Acquire idle readiness before injection, not by retrying an injected fault.
// Refresh is sent once; a coalesced pre-trigger candidate is excluded by its
// health attempt timestamp while the ordinary single scheduler finishes it.
func (c *core) idle() map[string]any {
	until := time.Now().Add(20 * time.Second)
	for time.Now().Before(until) {
		v := c.read()
		if v["observation"].(map[string]any)["collecting"] == false {
			return v
		}
		time.Sleep(50 * time.Millisecond)
	}
	need(false)
	return nil
}
