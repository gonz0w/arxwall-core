// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"io"
	"net"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Sixty-four distinct sender descriptors remain owned by the fixed client.
// Every received duplicate must be rejected without facts by the actual helper.
func pfDescriptorRequest(path string) error {
	files := []*os.File{}
	defer func() {
		for _, f := range files {
			_ = f.Close()
		}
	}()
	descriptors := []int{}
	for i := 0; i < 64; i++ {
		f, e := os.Open(os.DevNull)
		if e != nil {
			return errContract
		}
		files = append(files, f)
		descriptors = append(descriptors, int(f.Fd()))
	}
	v, e := pfExchange(path, []byte(`{"version":1,"operation":"pf-status"}`), syscall.UnixRights(descriptors...))
	if e != nil || len(v) != 2 || v["status"] != "invalid-request" {
		return errContract
	}
	for _, f := range files {
		if _, e := f.Stat(); e != nil {
			return errContract
		}
	}
	return nil
}

// EOF (including the seqpacket zero-length EOF) or a no-fact timeout frame
// within the server budget qualifies. The client's own deadline never does.
func pfIdleResult(elapsed time.Duration, data []byte, oob, flags int, e error) bool {
	if elapsed < 2*time.Second || elapsed >= 5*time.Second || oob != 0 || flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 {
		return false
	}
	if len(data) == 0 {
		return e == nil || e == io.EOF
	}
	if e != nil || len(data) > 256 {
		return false
	}
	// Fixed protocol encoder representation avoids accepting duplicate or extra
	// fields as an authorized timeout response. Whitespace around it is harmless.
	return strings.TrimSpace(string(data)) == `{"version":1,"status":"timeout"}`
}
func pfIdle(path string) error {
	c, e := net.DialTimeout("unixpacket", path, time.Second)
	if e != nil {
		return errContract
	}
	defer c.Close()
	u := c.(*net.UnixConn)
	start := time.Now()
	if u.SetDeadline(start.Add(5*time.Second)) != nil {
		return errContract
	}
	data, control := make([]byte, 257), make([]byte, syscall.CmsgSpace(0))
	n, oob, flags, _, e := u.ReadMsgUnix(data, control)
	if !pfIdleResult(time.Since(start), data[:n], oob, flags, e) {
		return errContract
	}
	return nil
}

// fstat -n -p uses native descriptor numbers, with '*' for non-vnode entries.
// Special text/wd/root/tr entries are not descriptors. No private rows escape.
func pfDescriptorTable(data []byte, pid int) ([]int, bool) {
	if pid <= 0 || len(data) == 0 || len(data) > 65536 || data[len(data)-1] != '\n' {
		return nil, false
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if strings.Join(strings.Fields(lines[0]), " ") != "USER CMD PID FD DEV INUM MODE R/W SZ|DV" {
		return nil, false
	}
	found := map[int]bool{}
	special := map[string]bool{}
	for _, line := range lines[1:] {
		f := strings.Fields(line)
		if len(f) < 5 || f[2] != strconv.Itoa(pid) {
			return nil, false
		}
		fd := strings.TrimSuffix(f[3], "*")
		switch fd {
		case "text", "wd", "root", "tr":
			if special[fd] || fd != f[3] {
				return nil, false
			}
			special[fd] = true
		default:
			n, e := strconv.Atoi(fd)
			if e != nil || n < 0 || n >= 128 || strconv.Itoa(n) != fd || found[n] {
				return nil, false
			}
			found[n] = true
		}
	}
	if len(found) < 3 {
		return nil, false
	}
	result := []int{}
	for fd := range found {
		result = append(result, fd)
	}
	sort.Ints(result)
	return result, true
}
func (s *suite) pfHelperState(h *pfHelper) bool {
	if h == nil || h.cmd == nil || h.cmd.Process == nil {
		return false
	}
	pid := h.cmd.Process.Pid
	row, ok := command(s.ctx, pfKernelOracle, strconv.Itoa(pid))
	if !ok || !pfKernelSandbox(row) {
		return false
	}
	parents, ok := command(s.ctx, "/bin/ps", "-A", "-o", "ppid=")
	return ok && historyCoreChildless(parents, pid)
}
func (s *suite) pfDescriptorSnapshot(h *pfHelper) ([]int, bool) {
	if !s.pfHelperState(h) {
		return nil, false
	}
	data, ok := command(s.ctx, "/usr/bin/fstat", "-n", "-p", strconv.Itoa(h.cmd.Process.Pid))
	if !ok {
		return nil, false
	}
	return pfDescriptorTable(data, h.cmd.Process.Pid)
}
func (s *suite) pfDescriptorBaseline(h *pfHelper) ([]int, error) {
	var prior []int
	equal := 0
	until := time.Now().Add(2 * time.Second)
	for time.Now().Before(until) {
		next, ok := s.pfDescriptorSnapshot(h)
		if !ok {
			return nil, errContract
		}
		if reflect.DeepEqual(next, prior) {
			equal++
		} else {
			equal = 0
		}
		if equal == 2 {
			return next, nil
		}
		prior = next
		if waitHistoryPause(s.ctx, 50*time.Millisecond) != nil {
			break
		}
	}
	return nil, errContract
}
func (s *suite) pfDescriptorsRestored(h *pfHelper, baseline []int) bool {
	until := time.Now().Add(2 * time.Second)
	for time.Now().Before(until) {
		next, ok := s.pfDescriptorSnapshot(h)
		if !ok {
			return false
		}
		if reflect.DeepEqual(next, baseline) {
			return true
		}
		if waitHistoryPause(s.ctx, 50*time.Millisecond) != nil {
			break
		}
	}
	return false
}
