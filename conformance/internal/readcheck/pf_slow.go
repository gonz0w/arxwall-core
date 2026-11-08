// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
)

// The idle client sends nothing. A timeout response is optional, but never
// supplies closure by itself; both paths require actual server EOF.
func pfSlowIdleFrame(data []byte, oob, flags int, e error, elapsed time.Duration) (closed, valid bool) {
	if elapsed < 2*time.Second || elapsed >= 5*time.Second {
		return false, false
	}
	if pfPeerClosed(len(data), oob, flags, e) {
		return true, true
	}
	return false, e == nil && oob == 0 && flags&^(syscall.MSG_EOR|pfPeerReceiveFlags) == 0 &&
		bytes.Equal(bytes.Trim(data, " \t\r\n"), []byte(`{"version":1,"status":"timeout"}`))
}

func pfSlowIdle(c *net.UnixConn, start, expires time.Time) error {
	if c.SetDeadline(expires) != nil {
		return pfPeerStage("deadline")
	}
	data, control := make([]byte, 257), make([]byte, syscall.CmsgSpace(0))
	n, oob, flags, _, e := c.ReadMsgUnix(data, control)
	closed, valid := pfSlowIdleFrame(data[:n], oob, flags, e, time.Since(start))
	if !valid {
		return pfPeerStage("denial-frame")
	}
	if !closed {
		n, oob, flags, _, e = c.ReadMsgUnix(data, control)
		if !pfPeerClosed(n, oob, flags, e) {
			return pfPeerStage("closure-frame")
		}
	}
	if !time.Now().Before(expires) {
		return pfPeerStage("closure-budget")
	}
	return nil
}

// Two handles exist before the healthy client writes. One five-second budget
// includes dialing and both exchanges; neither result closes a client handle
// until both finish. The current product serializes accepted sessions.
func pfSlowCohort(path string) error {
	start := time.Now()
	setup, expires := start.Add(time.Second), start.Add(5*time.Second)
	connections := make([]*net.UnixConn, 0, 2)
	defer func() {
		for _, c := range connections {
			_ = c.Close()
		}
	}()
	for range 2 {
		c, e := (&net.Dialer{Deadline: setup}).Dial("unixpacket", path)
		if e != nil {
			return pfPeerStage("dial")
		}
		connections = append(connections, c.(*net.UnixConn))
	}
	if !time.Now().Before(setup) {
		return pfPeerStage("deadline")
	}
	results := make(chan error, 2)
	go func() { results <- pfSlowIdle(connections[0], start, expires) }()
	go func() {
		results <- pfConcurrentExchange(connections[1], []byte(`{"version":1,"operation":"pf-status"}`), "ready", expires)
	}()
	var failure error
	for range 2 {
		if e := <-results; e != nil && failure == nil {
			failure = e
		}
	}
	return failure
}

func pfSlowRequest(path string) error {
	groups, e := syscall.Getgroups()
	ids := [4]int{os.Getuid(), os.Geteuid(), os.Getgid(), os.Getegid()}
	if runtime.GOOS != "openbsd" || runtime.GOARCH != "amd64" || e != nil || !pfMalformedAuthority(ids, groups) || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return pfPeerStage("authority")
	}
	return pfSlowCohort(path)
}
