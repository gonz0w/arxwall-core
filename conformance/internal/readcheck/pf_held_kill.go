// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const pfHeldConnected = "PF held idle connected\n"
const pfHeldClosed = "PF held idle EOF\n"

func pfHeldClient(c *net.UnixConn, output io.Writer) error {
	expires := time.Now().Add(5 * time.Second)
	if c.SetDeadline(expires) != nil {
		return errContract
	}
	if _, e := io.WriteString(output, pfHeldConnected); e != nil {
		return errContract
	}
	data, control := make([]byte, 257), make([]byte, syscall.CmsgSpace(0))
	n, oob, flags, _, e := c.ReadMsgUnix(data, control)
	if !pfPeerClosed(n, oob, flags, e) || !time.Now().Before(expires) {
		return errContract
	}
	_, e = io.WriteString(output, pfHeldClosed)
	return e
}

func pfHeldRequest(path string) error {
	groups, e := syscall.Getgroups()
	ids := [4]int{os.Getuid(), os.Geteuid(), os.Getgid(), os.Getegid()}
	if runtime.GOOS != "openbsd" || runtime.GOARCH != "amd64" || e != nil || !pfMalformedAuthority(ids, groups) || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return pfPeerStage("authority")
	}
	c, e := net.DialTimeout("unixpacket", path, time.Second)
	if e != nil {
		return errContract
	}
	defer c.Close()
	return pfHeldClient(c.(*net.UnixConn), os.Stdout)
}

// Fixed lifecycle output is protected while the controller independently reads
// the kernel. An already-closed peer cannot satisfy the pending precondition.
type pfHeldOutput struct {
	mu    sync.Mutex
	data  []byte
	ready chan struct{}
	once  sync.Once
}

func (o *pfHeldOutput) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.data)+len(p) > 64 {
		return 0, errContract
	}
	o.data = append(o.data, p...)
	if bytes.HasPrefix(o.data, []byte(pfHeldConnected)) {
		o.once.Do(func() { close(o.ready) })
	}
	return len(p), nil
}
func (o *pfHeldOutput) matches(want string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return string(o.data) == want
}

type pfHeldLink struct {
	fd            int
	local, remote string
}

func pfHeldPointer(s string) bool {
	if !strings.HasPrefix(s, "0x") {
		return false
	}
	n, e := strconv.ParseUint(s[2:], 16, 64)
	return e == nil && n > 0 && "0x"+strconv.FormatUint(n, 16) == s
}
func pfHeldSocket(data []byte, pid, fd int, path string) (pfHeldLink, bool) {
	if _, ok := pfDescriptorTable(data, pid); !ok {
		return pfHeldLink{}, false
	}
	var link pfHeldLink
	found := false
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")[1:] {
		f := strings.Fields(line)
		n, e := strconv.Atoi(strings.TrimSuffix(f[3], "*"))
		if e != nil || n < 3 || fd >= 0 && n != fd {
			continue
		}
		if fd < 0 && (len(f) < 6 || f[4] != "unix" || f[5] != "seqpak") {
			continue
		}
		if found || (len(f) != 9 && len(f) != 10) || f[3] != strconv.Itoa(n)+"*" || f[4] != "unix" || f[5] != "seqpak" || f[7] != "<->" || !pfHeldPointer(f[6]) || !pfHeldPointer(f[8]) || f[6] == f[8] || len(f) == 10 && f[9] != path {
			return pfHeldLink{}, false
		}
		found = true
		link = pfHeldLink{n, f[6], f[8]}
	}
	return link, found
}

// Reciprocal private PCB values bind the helper's one extra accepted descriptor
// to this owned client, excluding an unrelated periodic Core connection. Values
// remain in memory/private diagnostics and never enter public receipts.
func pfHeldPeer(helper, probe []byte, helperPID, probePID int, baseline []int, path string) (pfHeldLink, bool) {
	fds, ok := pfDescriptorTable(helper, helperPID)
	if !ok || len(fds) != len(baseline)+1 || len(baseline) < 3 {
		return pfHeldLink{}, false
	}
	prior := map[int]bool{}
	for _, fd := range baseline {
		if fd < 0 || fd >= 128 || prior[fd] {
			return pfHeldLink{}, false
		}
		prior[fd] = true
	}
	extra := -1
	for _, fd := range fds {
		if prior[fd] {
			delete(prior, fd)
		} else if extra < 0 {
			extra = fd
		} else {
			return pfHeldLink{}, false
		}
	}
	if len(prior) != 0 || extra < 3 {
		return pfHeldLink{}, false
	}
	a, ok := pfHeldSocket(helper, helperPID, extra, path)
	b, valid := pfHeldSocket(probe, probePID, -1, path)
	return a, ok && valid && a.local == b.remote && a.remote == b.local
}
func (s *suite) pfHeldPeerSnapshot(h *pfHelper, p *service, baseline []int, path string) (pfHeldLink, bool) {
	if !s.pfHelperState(h) {
		return pfHeldLink{}, false
	}
	a, ok := command(s.ctx, "/usr/bin/fstat", "-n", "-p", strconv.Itoa(h.cmd.Process.Pid))
	b, valid := command(s.ctx, "/usr/bin/fstat", "-n", "-p", strconv.Itoa(p.cmd.Process.Pid))
	if !ok || !valid {
		return pfHeldLink{}, false
	}
	return pfHeldPeer(a, b, h.cmd.Process.Pid, p.cmd.Process.Pid, baseline, path)
}

// Only the exec.Cmd-owned helper is signalled. Native inventory never supplies
// authority to kill a discovered PID. The two-second pre-fault window begins
// before probe Start, excluding the product's natural three-second idle timeout.
func (s *suite) pfKillHeld(h *pfHelper, binary, path string, baseline []int) (killed, passed bool) {
	ctx, cancel := context.WithTimeout(s.ctx, 6*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, binary, "--helper-request", "held-idle-kill", "--socket", path)
	c.Env = cleanEnvironment()
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Credential: pfUser}
	c.Cancel = func() error { return syscall.Kill(-c.Process.Pid, syscall.SIGKILL) }
	c.WaitDelay = 2 * time.Second
	out := &pfHeldOutput{ready: make(chan struct{})}
	diagnostic := &limitBuffer{limit: 128}
	c.Stdout, c.Stderr = out, diagnostic
	start := time.Now()
	if c.Start() != nil {
		return false, false
	}
	p := &service{cmd: c, done: make(chan struct{})}
	go func() { p.err = c.Wait(); close(p.done) }()
	defer p.kill()
	select {
	case <-out.ready:
	case <-p.done:
		return false, false
	case <-ctx.Done():
		return false, false
	case <-time.After(time.Second):
		return false, false
	}
	var accepted pfHeldLink
	observed := false
	for time.Since(start) < 1500*time.Millisecond && ctx.Err() == nil {
		link, ok := s.pfHeldPeerSnapshot(h, p, baseline, path)
		if ok {
			accepted = link
			observed = true
			break
		}
		if waitHistoryPause(ctx, 10*time.Millisecond) != nil {
			break
		}
	}
	if !observed || !out.matches(pfHeldConnected) {
		return false, false
	}
	last, ok := s.pfHeldPeerSnapshot(h, p, baseline, path)
	select {
	case <-p.done:
		return false, false
	default:
	}
	if !ok || !reflect.DeepEqual(last, accepted) || !out.matches(pfHeldConnected) || time.Since(start) >= 2*time.Second || ctx.Err() != nil {
		return false, false
	}
	if h.cmd.Process.Signal(syscall.SIGKILL) != nil {
		return false, false
	}
	killed = true
	killInBudget := time.Since(start) < 2*time.Second && ctx.Err() == nil
	select {
	case e := <-h.done:
		var exit *exec.ExitError
		if !errors.As(e, &exit) {
			return true, false
		}
		status, ok := exit.Sys().(syscall.WaitStatus)
		if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
			return true, false
		}
	case <-time.After(time.Second):
		_ = syscall.Kill(-h.cmd.Process.Pid, syscall.SIGKILL)
		select {
		case <-h.done:
		case <-time.After(2 * time.Second):
		}
		return true, false
	}
	select {
	case <-p.done:
		return true, killInBudget && ctx.Err() == nil && p.err == nil && out.matches(pfHeldConnected+pfHeldClosed) && len(diagnostic.data) == 0
	case <-ctx.Done():
	case <-time.After(time.Second):
	}
	return true, false
}
