// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
)

// Failure diagnostics are fixed stages, never native errors, paths or frames.
type pfPeerStage string

func (s pfPeerStage) Error() string { return "fixed PF peer probe failed: " + string(s) }

func pfPeerDiagnostic(raw []byte) string {
	for _, stage := range []pfPeerStage{"authority", "dial", "deadline", "request-write", "denial-read", "denial-frame", "closure-read", "closure-frame", "closure-budget"} {
		if string(raw) == stage.Error()+"\n" {
			return string(stage)
		}
	}
	return "probe-execution"
}

func pfPeerCommand(ctx context.Context, user *syscall.Credential, binary, mode, path string) string {
	budget := 5 * time.Second
	if mode == "slow-idle-read" {
		budget = 8 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	c := exec.CommandContext(ctx, binary, "--helper-request", mode, "--socket", path)
	c.Env = cleanEnvironment()
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Credential: user}
	c.Cancel = func() error { return syscall.Kill(-c.Process.Pid, syscall.SIGKILL) }
	c.WaitDelay = 2 * time.Second
	out, diagnostic := &limitBuffer{limit: 1}, &limitBuffer{limit: 128}
	c.Stdout, c.Stderr = out, diagnostic
	if e := c.Run(); e == nil && ctx.Err() == nil && len(out.data) == 0 && len(diagnostic.data) == 0 {
		return ""
	}
	return pfPeerDiagnostic(diagnostic.data)
}

// Only the two declared disposable wrong-UID identities may exercise these
// probes. A filesystem group deliberately grants reachability, never PF authority.
func pfPeerAuthority(mode string, ids [4]int, groups []int) bool {
	switch mode {
	case "wrong-primary-group":
		return ids == [4]int{32765, 32765, 32767, 32767} && len(groups) == 0
	case "wrong-supplementary-group":
		return ids == [4]int{32765, 32765, 32765, 32765} && len(groups) == 1 && groups[0] == 32767
	}
	return false
}
func pfPeerRefusal(data []byte, elapsed time.Duration) bool {
	return pfNoFactDenial(data, elapsed, "unauthorized")
}
func pfPeerClosed(n, oob, flags int, e error) bool {
	// OpenBSD preserves Go's close-on-exec and nonblocking receive input flags
	// at EOF. MSG_EOR would denote a record, not connection closure.
	return n == 0 && oob == 0 && flags&^pfPeerReceiveFlags == 0 && (e == nil || e == io.EOF)
}
func pfPeerRequest(path, mode string) error {
	groups, e := syscall.Getgroups()
	ids := [4]int{os.Getuid(), os.Geteuid(), os.Getgid(), os.Getegid()}
	if runtime.GOOS != "openbsd" || runtime.GOARCH != "amd64" || e != nil || !pfPeerAuthority(mode, ids, groups) || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return pfPeerStage("authority")
	}
	return pfDeniedExchange(path, nil, "unauthorized")
}

// nil sends nothing (wrong-peer admission); non-nil is one complete fixed
// malformed request. A client-side close or deadline never proves server EOF.
func pfDeniedExchange(path string, packet []byte, status string) error {
	start := time.Now()
	c, e := net.DialTimeout("unixpacket", path, time.Second)
	if e != nil {
		return pfPeerStage("dial")
	}
	defer c.Close()
	u := c.(*net.UnixConn)
	if u.SetDeadline(start.Add(2*time.Second)) != nil {
		return pfPeerStage("deadline")
	}
	if packet != nil {
		n, oob, e := u.WriteMsgUnix(packet, nil, nil)
		if e != nil || n != len(packet) || oob != 0 {
			return pfPeerStage("request-write")
		}
	}
	data, control := make([]byte, 257), make([]byte, syscall.CmsgSpace(0))
	n, oob, flags, _, e := u.ReadMsgUnix(data, control)
	if e != nil {
		return pfPeerStage("denial-read")
	}
	if oob != 0 || flags&^(syscall.MSG_EOR|pfPeerReceiveFlags) != 0 || !pfNoFactDenial(data[:n], time.Since(start), status) {
		return pfPeerStage("denial-frame")
	}
	n, oob, flags, _, e = u.ReadMsgUnix(data, control)
	if e != nil && e != io.EOF {
		return pfPeerStage("closure-read")
	}
	if !pfPeerClosed(n, oob, flags, e) {
		return pfPeerStage("closure-frame")
	}
	if time.Since(start) >= 2*time.Second {
		return pfPeerStage("closure-budget")
	}
	return nil
}
