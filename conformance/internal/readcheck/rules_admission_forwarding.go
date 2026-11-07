// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const admissionConnected = "admission connected\n"
const admissionClosed = "admission closed without facts\n"

// The separate unprivileged fixture connects but sends neither bytes nor rights.
// Only EOF without a single response byte qualifies the native admission timeout.
func RunRulesAdmissionProbe(ctx context.Context, output io.Writer) error {
	groups, e := syscall.Getgroups()
	if runtime.GOOS != "openbsd" || runtime.GOARCH != "amd64" || os.Getuid() != 65534 || os.Geteuid() != 65534 || os.Getgid() != 65534 || os.Getegid() != 65534 || e != nil || len(groups) != 0 {
		return errContract
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	c, e := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", ruleSocket)
	if e != nil {
		return errContract
	}
	defer c.Close()
	connected := time.Now()
	deadline, _ := ctx.Deadline()
	if c.SetDeadline(deadline) != nil {
		return errContract
	}
	if _, e = io.WriteString(output, admissionConnected); e != nil {
		return errContract
	}
	var b [1]byte
	n, e := c.Read(b[:])
	if n != 0 || !errors.Is(e, io.EOF) || ctx.Err() != nil || time.Since(connected) < 2500*time.Millisecond || time.Since(connected) > 5500*time.Millisecond {
		return errContract
	}
	_, e = io.WriteString(output, admissionClosed)
	return e
}

type admissionOutput struct {
	mu    sync.Mutex
	data  []byte
	ready chan struct{}
	once  sync.Once
}

func (o *admissionOutput) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.data)+len(p) > 128 {
		return 0, errContract
	}
	o.data = append(o.data, p...)
	if strings.HasPrefix(string(o.data), admissionConnected) {
		o.once.Do(func() { close(o.ready) })
	}
	return len(p), nil
}
func (o *admissionOutput) complete() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return string(o.data) == admissionConnected+admissionClosed
}

type admissionProbe struct {
	service    *service
	output     *admissionOutput
	diagnostic *limitBuffer
}

func startAdmissionProbe(ctx context.Context) (*admissionProbe, error) {
	binary, e := os.Executable()
	if e != nil {
		return nil, errContract
	}
	c := exec.CommandContext(ctx, binary, "--disposable", "--admission-probe")
	c.Env = cleanEnvironment()
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Credential: ruleUser}
	c.Cancel = func() error { return syscall.Kill(-c.Process.Pid, syscall.SIGKILL) }
	c.WaitDelay = 2 * time.Second
	out := &admissionOutput{ready: make(chan struct{})}
	diagnostic := &limitBuffer{limit: 128}
	c.Stdout, c.Stderr = out, diagnostic
	if c.Start() != nil {
		return nil, errContract
	}
	s := &service{cmd: c, done: make(chan struct{})}
	go func() { s.err = c.Wait(); close(s.done) }()
	select {
	case <-out.ready:
		return &admissionProbe{s, out, diagnostic}, nil
	case <-s.done:
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
	}
	s.kill()
	return nil, errContract
}
func (p *admissionProbe) finish(ctx context.Context) bool {
	select {
	case <-p.service.done:
		return p.service.err == nil && p.output.complete() && len(p.diagnostic.data) == 0
	case <-ctx.Done():
	case <-time.After(6 * time.Second):
	}
	return false
}

// Inventory never authorizes signalling an entry or worker PID. The only signal
// goes to the independently owned listener exec.Cmd. A discovered entry must
// disappear naturally; unknown ownership or extra entries/workers fail the test.
func admissionEntry(data []byte, parent, expected int) (int, bool) {
	if len(data) == 0 || len(data) > 2<<20 {
		return 0, false
	}
	seen := map[int]bool{}
	foundParent := parent == 0
	entry := 0
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		f := strings.Fields(line)
		if len(f) != 5 {
			return 0, false
		}
		v := [4]int{}
		for i := range v {
			n, e := strconv.Atoi(f[i])
			if e != nil || n < 0 || strconv.Itoa(n) != f[i] {
				return 0, false
			}
			v[i] = n
		}
		if v[0] < 1 || seen[v[0]] {
			return 0, false
		}
		seen[v[0]] = true
		if parent > 0 && v[0] == parent {
			if v[2] != 0 || v[3] != 0 || f[4] != "listener" {
				return 0, false
			}
			foundParent = true
		}
		if v[2] == 32765 || v[3] == 32765 || f[4] == "worker" {
			return 0, false
		}
		candidate := strings.HasPrefix(f[4], "arxwall-rule-r")
		if parent > 0 && v[1] == parent && !candidate {
			return 0, false
		}
		if !candidate {
			continue
		}
		if entry != 0 || v[2] != 0 || v[3] != 0 || parent > 0 && v[1] != parent || expected > 0 && v[0] != expected || parent == 0 && v[1] != 1 {
			return 0, false
		}
		entry = v[0]
	}
	return entry, foundParent
}
func admissionInventory(ctx context.Context, parent, expected int) (int, bool) {
	data, ok := command(ctx, "/bin/ps", "-axo", "pid=,ppid=,uid=,gid=,ucomm=")
	if !ok {
		return 0, false
	}
	return admissionEntry(data, parent, expected)
}
func admissionDescriptors(data []byte) bool {
	if len(data) == 0 || len(data) > 16384 || strings.Contains(string(data), "/dev/pf") {
		return false
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	column := -1
	for i, f := range strings.Fields(lines[0]) {
		if f == "FD" {
			column = i
		}
	}
	if column < 0 {
		return false
	}
	seen := map[int]bool{}
	for _, line := range lines[1:] {
		f := strings.Fields(line)
		if len(f) <= column {
			return false
		}
		token := f[column]
		if token == "text" || token == "wd" || token == "root" {
			continue
		}
		fd, e := strconv.Atoi(strings.TrimSuffix(token, "*"))
		if e != nil || fd < 0 || fd > 3 || seen[fd] {
			return false
		}
		seen[fd] = true
		if fd == 3 {
			if token != "3*" || len(f) <= column+2 || f[column+1] != "unix" || f[column+2] != "stream" {
				return false
			}
		} else if token != strconv.Itoa(fd) {
			return false
		}
	}
	return len(seen) == 4
}
func waitAdmissionEntry(ctx context.Context, parent int) (int, error) {
	until := time.Now().Add(time.Second)
	for time.Now().Before(until) && ctx.Err() == nil {
		pid, ok := admissionInventory(ctx, parent, 0)
		if !ok {
			return 0, errContract
		}
		if pid > 0 && ruleJournal("!") {
			data, valid := command(ctx, "/usr/bin/fstat", "-p", strconv.Itoa(pid))
			if !valid || !admissionDescriptors(data) {
				return 0, errContract
			}
			return pid, nil
		}
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Millisecond):
		}
	}
	return 0, errContract
}
func admissionNoSurvivors(ctx context.Context) bool {
	pid, ok := admissionInventory(ctx, 0, 0)
	return ok && pid == 0
}
func waitAdmissionGone(ctx context.Context, expected int) bool {
	until := time.Now().Add(2 * time.Second)
	for time.Now().Before(until) && ctx.Err() == nil {
		pid, ok := admissionInventory(ctx, 0, expected)
		if !ok {
			return false
		}
		if pid == 0 {
			return true
		}
		select {
		case <-ctx.Done():
		case <-time.After(20 * time.Millisecond):
		}
	}
	return false
}

func admissionJournalShape(st *syscall.Stat_t) bool {
	return st != nil && st.Mode&syscall.S_IFMT == syscall.S_IFREG && st.Mode&07777 == 0600 && st.Uid == 0 && st.Gid == 0 && st.Nlink == 1 && st.Size == 1
}

// Explicit root disposable-fixture reconciliation only. Never create/replace a
// journal or clear arbitrary/unknown bytes. Keep the same inode exclusively
// locked across a fresh no-survivor check, exact known-byte read and fsync.
func resetAdmissionJournal(ctx context.Context) bool {
	if runtime.GOOS != "openbsd" || os.Getuid() != 0 || os.Geteuid() != 0 {
		return false
	}
	fd, e := syscall.Open(ruleMark, syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return false
	}
	f := os.NewFile(uintptr(fd), ruleMark)
	defer f.Close()
	if syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return false
	}
	defer syscall.Flock(fd, syscall.LOCK_UN)
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || !admissionJournalShape(&st) || !admissionNoSurvivors(ctx) {
		return false
	}
	info, e := os.Lstat(ruleMark)
	current, ok := infoSys(info)
	if e != nil || !ok || current.Dev != st.Dev || current.Ino != st.Ino || !admissionJournalShape(current) {
		return false
	}
	var b [2]byte
	n, e := f.ReadAt(b[:], 0)
	if n != 1 || !errors.Is(e, io.EOF) || b[0] != '!' || !admissionNoSurvivors(ctx) {
		return false
	}
	if f.Truncate(0) != nil || f.Sync() != nil || syscall.Fstat(fd, &st) != nil || st.Size != 0 {
		return false
	}
	return ruleJournal("")
}
func infoSys(info os.FileInfo) (*syscall.Stat_t, bool) {
	if info == nil {
		return nil, false
	}
	v, ok := info.Sys().(*syscall.Stat_t)
	return v, ok
}

func RunRulesAdmissionForwarding(ctx context.Context, c RuleConfig, input io.Reader, output io.Writer) error {
	return runRulesForwarding(ctx, c, input, output, ruleForwardingAdmissionFault)
}
