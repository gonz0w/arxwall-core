// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const pfKernelOracle = "/home/arxwall-conformance/pf-kernel-oracle"

// The independent native C fixture emits typed kernel values without PID,
// pointers, commands, private groups or raw process rows. Duplicate keys and
// unknown fields never qualify an observed profile.
func pfKernelProfile(data []byte) (object, bool) {
	if len(data) == 0 || len(data) > 2048 || data[len(data)-1] != '\n' {
		return nil, false
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	first, e := d.Token()
	if e != nil || first != json.Delim('{') {
		return nil, false
	}
	v := object{}
	for d.More() {
		token, e := d.Token()
		key, ok := token.(string)
		if e != nil || !ok || len(v) >= 10 {
			return nil, false
		}
		if _, exists := v[key]; exists {
			return nil, false
		}
		var value any
		if d.Decode(&value) != nil {
			return nil, false
		}
		v[key] = value
	}
	last, e := d.Token()
	if e != nil || last != json.Delim('}') {
		return nil, false
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return nil, false
	}
	if len(v) != 10 || v["version"] != json.Number("1") || v["kind"] != "independent-pf-kernel-profile" {
		return nil, false
	}
	ids, ok := v["ids"].([]any)
	if !ok || len(ids) != 6 {
		return nil, false
	}
	for _, id := range ids {
		n, ok := id.(json.Number)
		if !ok || !decimal(string(n)) {
			return nil, false
		}
	}
	count, ok := v["group_count"].(json.Number)
	if !ok {
		return nil, false
	}
	n, e := strconv.ParseUint(string(count), 10, 16)
	if e != nil || n > 16 || strconv.FormatUint(n, 10) != string(count) {
		return nil, false
	}
	promises, ok := v["promises"].([]any)
	if !ok || len(promises) > 64 {
		return nil, false
	}
	seen := map[string]bool{}
	for _, raw := range promises {
		promise, ok := raw.(string)
		if !ok || promise == "" || seen[promise] {
			return nil, false
		}
		seen[promise] = true
	}
	for _, key := range []string{"pledged", "unknown_promises", "unveil_active", "unveil_locked", "live"} {
		if _, ok := v[key].(bool); !ok {
			return nil, false
		}
	}
	return v, true
}
func pfKernelIdentity(data []byte) bool {
	v, ok := pfKernelProfile(data)
	if !ok || v["group_count"] != json.Number("0") {
		return false
	}
	for _, id := range v["ids"].([]any) {
		if id != json.Number("32766") {
			return false
		}
	}
	return true
}
func pfKernelSandbox(data []byte) bool {
	v, ok := pfKernelProfile(data)
	if !ok || !pfKernelIdentity(data) || v["pledged"] != true || v["unknown_promises"] != false || v["unveil_active"] != true || v["unveil_locked"] != true || v["live"] != true {
		return false
	}
	promises := v["promises"].([]any)
	if len(promises) != 4 {
		return false
	}
	expected := map[string]bool{"stdio": true, "unix": true, "recvfd": true, "pf": true}
	for _, promise := range promises {
		if !expected[promise.(string)] {
			return false
		}
	}
	return true
}
func pfDeviceNumber(value string) bool {
	parts := strings.Split(value, ",")
	if len(parts) != 2 {
		return false
	}
	for _, part := range parts {
		n, e := strconv.ParseUint(part, 10, 32)
		if e != nil || strconv.FormatUint(n, 10) != part {
			return false
		}
	}
	return true
}

// fstat's fixed /dev/pf file filter binds its NAME to the existing native node;
// the capability must be exactly one normal baseline FD, read-only and CLOEXEC.
// This observes retained descriptor properties, not arbitrary ioctl behavior.
func pfReadOnlyCapability(data []byte, pid int, baseline []int) (int, bool) {
	if pid <= 0 || len(data) == 0 || len(data) > 4096 || data[len(data)-1] != '\n' {
		return 0, false
	}
	for _, b := range data {
		if b > 127 || b == 0 {
			return 0, false
		}
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) != 2 || strings.Join(strings.Fields(lines[0]), " ") != "USER CMD PID FD DEV INUM MODE R/W SZ|DV NAME" {
		return 0, false
	}
	f := strings.Fields(lines[1])
	if len(f) != 10 || f[2] != strconv.Itoa(pid) || !pfDeviceNumber(f[4]) || !pfDeviceNumber(f[8]) || f[9] != "/dev/pf" {
		return 0, false
	}
	fd, e := strconv.Atoi(f[3])
	if e != nil || fd < 3 || fd >= 128 || strconv.Itoa(fd) != f[3] {
		return 0, false
	}
	found := false
	for _, n := range baseline {
		if n == fd {
			found = true
		}
	}
	inode, e := strconv.ParseUint(f[5], 10, 64)
	if !found || e != nil || inode == 0 || strconv.FormatUint(inode, 10) != f[5] {
		return 0, false
	}
	mode, e := strconv.ParseUint(f[6], 8, 32)
	if e != nil || mode&0170000 != 0020000 || len(f[6]) > 7 || strconv.FormatUint(mode, 8) != strings.TrimLeft(f[6], "0") {
		return 0, false
	}
	if f[7] != "re" && f[7] != "er" {
		return 0, false
	}
	return fd, true
}
func (s *suite) pfCapability(h *pfHelper, baseline []int) (int, bool) {
	if !s.pfHelperState(h) {
		return 0, false
	}
	data, ok := command(s.ctx, "/usr/bin/fstat", "-n", "-p", strconv.Itoa(h.cmd.Process.Pid), "/dev/pf")
	if !ok {
		return 0, false
	}
	return pfReadOnlyCapability(data, h.cmd.Process.Pid, baseline)
}

// An owned base process has exactly the worker credentials but lacks the helper
// sandbox. This actual kernel negative control must not satisfy the full oracle.
func (s *suite) pfSandboxNegative() (passed bool) {
	ctx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sleep", "20")
	cmd.Env = cleanEnvironment()
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Credential: &syscall.Credential{Uid: 32766, Gid: 32766, Groups: []uint32{}}}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 2 * time.Second
	out, diagnostic := &limitBuffer{limit: 1}, &limitBuffer{limit: 1}
	cmd.Stdout, cmd.Stderr = out, diagnostic
	if cmd.Start() != nil {
		return false
	}
	h := &pfHelper{cmd: cmd, done: make(chan error, 1)}
	go func() { h.done <- cmd.Wait() }()
	defer func() {
		if h.stop() != nil || len(out.data) != 0 || len(diagnostic.data) != 0 {
			passed = false
		}
	}()
	data, ok := command(ctx, pfKernelOracle, strconv.Itoa(cmd.Process.Pid))
	return ok && ctx.Err() == nil && pfKernelIdentity(data) && !pfKernelSandbox(data)
}
