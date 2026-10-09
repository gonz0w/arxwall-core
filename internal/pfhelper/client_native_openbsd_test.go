//go:build openbsd && cgo

// SPDX-License-Identifier: BSD-3-Clause
package pfhelper

import (
	"context"
	"errors"
	"flag"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

var clientCase = flag.String("client-case", "", "disposable private client case")

func descriptorCount() int {
	n := 0
	for fd := 0; fd < 512; fd++ {
		if _, _, err := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0); err == 0 {
			n++
		}
	}
	return n
}

func TestNativeClientBoundary(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Fatal("requires disposable root fixture")
	}
	if _, err := NewClient("/tmp/arx-client/socket"); !errors.Is(err, ErrClient) {
		t.Fatal("root client accepted")
	}
	for _, mode := range []string{"ready", "rights", "oversized", "symlink", "writable", "offline"} {
		t.Run(mode, func(t *testing.T) {
			directory, err := os.MkdirTemp("/tmp", "arx-pfc-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(directory)
			if os.Chown(directory, 0, 32767) != nil || os.Chmod(directory, 0710) != nil {
				t.Fatal("fixture ownership")
			}
			path := filepath.Join(directory, "socket")
			listener, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			if os.Chown(path, 0, 32767) != nil || os.Chmod(path, 0660) != nil {
				t.Fatal("fixture socket mode")
			}
			if mode == "symlink" {
				alias := filepath.Join(directory, "alias")
				if os.Symlink(path, alias) != nil {
					t.Fatal("fixture alias")
				}
				path = alias
			}
			if mode == "writable" && os.Chmod(directory, 0730) != nil {
				t.Fatal("fixture parent mode")
			}
			if mode == "offline" {
				listener.Close()
			}
			file, err := os.Open(os.DevNull)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			done := make(chan struct{})
			go func() {
				defer close(done)
				for {
					conn, err := listener.AcceptUnix()
					if err != nil {
						return
					}
					_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
					request := make([]byte, 129)
					n, _, _, _, err := conn.ReadMsgUnix(request, nil)
					if err == nil && string(request[:n]) == `{"version":1,"operation":"pf-status"}` {
						data := []byte(`{"version":1,"status":"ready","pf":{"enabled":false,"state_count":18446744073709551615}}`)
						var rights []byte
						if mode == "rights" {
							fds := make([]int, 64)
							for i := range fds {
								fds[i] = int(file.Fd())
							}
							rights = syscall.UnixRights(fds...)
						}
						if mode == "oversized" {
							data = make([]byte, 1024)
						}
						_, _, _ = conn.WriteMsgUnix(data, rights, nil)
					}
					conn.Close()
				}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestNativeClientReadChild$", "-test.v", "-helper-socket="+path, "-client-case="+mode)
			child.Env = []string{"PATH=/bin:/usr/bin", "TZ=UTC", "ARX_HELPER_CHILD=1"}
			child.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 32767, Gid: 32767, Groups: []uint32{}}}
			out, err := child.CombinedOutput()
			listener.Close()
			<-done
			if err != nil {
				t.Fatalf("native client boundary failed: %v\n%s", err, out)
			}
		})
	}
}

func TestNativeClientReadChild(t *testing.T) {
	if os.Getenv("ARX_HELPER_CHILD") == "" {
		t.Skip("subprocess entry point")
	}
	c, err := NewClient(*nativeSocket)
	if err != nil {
		t.Fatal("native client configuration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	check := func() {
		t.Helper()
		r, err := c.Read(ctx)
		switch *clientCase {
		case "ready":
			if err != nil || r.PF == nil || r.PF.Enabled || r.PF.StateCount != ^uint64(0) {
				t.Fatal("real seqpacket/peer/precision")
			}
		case "rights", "oversized":
			if !errors.Is(err, ErrResponse) || r.PF != nil {
				t.Fatal("native unsafe response acquired facts")
			}
		case "symlink", "writable":
			if !errors.Is(err, ErrPeer) {
				t.Fatal("unsafe socket accepted")
			}
		case "offline":
			if !errors.Is(err, ErrTransport) {
				t.Fatal("offline helper fabricated facts")
			}
		default:
			t.Fatal("unknown fixture")
		}
	}
	check() // Warm the Go poller before checking descriptor ownership.
	before := descriptorCount()
	for i := 0; i < 16; i++ {
		check()
	}
	if descriptorCount() != before {
		t.Fatal("client descriptor leak")
	}
}
