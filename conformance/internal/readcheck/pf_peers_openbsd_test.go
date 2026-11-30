//go:build openbsd

// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"net"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// Native transport regression only; the actual helper's caller denial remains
// a separate mandatory composition check with exact native credential guards.
func TestPFPeerNativeEOFContainsOnlyReceiveInputFlags(t *testing.T) {
	path := filepath.Join(t.TempDir(), "socket")
	l, e := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if e != nil {
		t.Fatal("native listener unavailable")
	}
	defer l.Close()
	done := make(chan bool, 1)
	go func() {
		c, e := l.AcceptUnix()
		if e != nil {
			done <- false
			return
		}
		defer c.Close()
		if c.SetDeadline(time.Now().Add(time.Second)) != nil {
			done <- false
			return
		}
		_, e = c.Write([]byte(`{"version":1,"status":"unauthorized"}`))
		done <- e == nil
	}()
	c, e := net.DialTimeout("unixpacket", path, time.Second)
	if e != nil {
		t.Fatal("native client unavailable")
	}
	defer c.Close()
	u := c.(*net.UnixConn)
	if u.SetDeadline(time.Now().Add(2*time.Second)) != nil {
		t.Fatal("native deadline unavailable")
	}
	data, control := make([]byte, 257), make([]byte, syscall.CmsgSpace(0))
	n, oob, flags, _, e := u.ReadMsgUnix(data, control)
	if e != nil || oob != 0 || flags&^(syscall.MSG_EOR|pfPeerReceiveFlags) != 0 || !pfPeerRefusal(data[:n], time.Second) {
		t.Fatal("native fixed frame refused")
	}
	n, oob, flags, _, e = u.ReadMsgUnix(data, control)
	if flags != pfPeerReceiveFlags || !pfPeerClosed(n, oob, flags, e) {
		t.Fatal("native EOF must contain exactly the close-on-exec/nonblocking input flags and no record")
	}
	if !<-done {
		t.Fatal("native server write failed")
	}
}
