//go:build openbsd && cgo

// SPDX-License-Identifier: BSD-3-Clause

package openbsd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func childCommand(ctx context.Context, test, mode string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+test+"$", "-test.v")
	cmd.Env = []string{"PATH=/bin:/usr/bin", "LANG=C", "LC_ALL=C", "TZ=UTC", "ARX_BINDING_CHILD=" + mode}
	cmd.WaitDelay = time.Second
	return cmd
}

func TestNativePeerIdentity(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Fatal("native credential qualification requires a disposable root fixture")
	}
	for _, uid := range []uint32{0, 32767} {
		t.Run(fmt.Sprint(uid), func(t *testing.T) {
			dir, err := os.MkdirTemp("/tmp", "arx-peer-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(dir)
			// Deliberately reachable by the other UID in this test only. Production
			// socket permissions and UID authorization are separate helper policy.
			if err := os.Chmod(dir, 0711); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "socket")
			listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			if err := os.Chmod(path, 0666); err != nil {
				t.Fatal(err)
			}
			if err := listener.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()
			cmd := childCommand(ctx, "TestPeerChild", path)
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid, Groups: []uint32{}}}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			waited := false
			defer func() {
				if !waited {
					cancel()
					_ = cmd.Wait()
				}
			}()
			conn, err := listener.AcceptUnix()
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			identity, err := PeerIdentity(conn)
			if err != nil || identity != (Identity{UID: uid, GID: uid}) {
				t.Fatalf("kernel identity = %+v, %v; want %d", identity, err, uid)
			}
			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
			if identity, err := PeerIdentity(conn); err == nil || identity != (Identity{}) {
				t.Fatalf("closed connection returned %+v, %v", identity, err)
			}
			waited = true
			if err := cmd.Wait(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestPeerChild(t *testing.T) {
	path := os.Getenv("ARX_BINDING_CHILD")
	if path == "" {
		t.Skip("subprocess entry point")
	}
	conn, err := net.DialTimeout("unix", path, 20*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var buffer [1]byte
	_, err = conn.Read(buffer[:]) // Parent keeps this caller alive until credentials are read.
	if !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
}

func TestNativeConfinement(t *testing.T) {
	for _, mode := range []string{"runtime", "unveil", "unix", "deny-file", "deny-inet", "exec-empty", "exec-preserve"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			cmd := childCommand(ctx, "TestConfinementChild", mode)
			output, err := cmd.CombinedOutput()
			if ctx.Err() != nil {
				t.Fatalf("child deadline: %s", output)
			}
			if mode == "deny-file" || mode == "deny-inet" || mode == "exec-empty" {
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGABRT || !strings.Contains(string(output), "confinement-applied") {
					t.Fatalf("expected kernel SIGABRT after binding: %v\n%s", err, output)
				}
			} else if mode == "exec-preserve" {
				if err != nil || !strings.Contains(string(output), `"runtime_probe":"passed"`) {
					t.Fatalf("inherited exec policy failed: %v\n%s", err, output)
				}
			} else if err != nil || !strings.Contains(string(output), "binding-case-passed") {
				t.Fatalf("binding child failed: %v\n%s", err, output)
			}
		})
	}
}

func TestConfinementChild(t *testing.T) {
	mode := os.Getenv("ARX_BINDING_CHILD")
	if mode == "" {
		t.Skip("subprocess entry point")
	}
	// Disable crash artifacts before confinement; the test deliberately violates pledge.
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{}); err != nil {
		t.Fatal(err)
	}
	switch mode {
	case "runtime", "deny-file", "deny-inet":
		if err := Pledge("stdio", nil); err != nil {
			t.Fatal(err)
		}
		fmt.Println("confinement-applied")
		if mode == "deny-file" {
			// A different Go thread must be restricted too.
			done := make(chan struct{})
			go func() { _, _ = os.ReadFile("/etc/hosts"); close(done) }()
			<-done
			t.Fatal("file read survived revoked rpath")
		}
		if mode == "deny-inet" {
			_, _ = net.Listen("tcp4", "127.0.0.1:0")
			t.Fatal("Internet socket survived revoked inet")
		}
		if err := Pledge("stdio rpath", nil); !errors.Is(err, syscall.EPERM) {
			t.Fatalf("pledge widening = %v", err)
		}
		runtimeWork(t)
	case "unveil":
		if err := Unveil("/etc/hosts", "r"); err != nil {
			t.Fatal(err)
		}
		if err := LockUnveil(); err != nil {
			t.Fatal(err)
		}
		if err := Pledge("stdio rpath wpath unveil", nil); err != nil {
			t.Fatal(err)
		}
		if _, err := os.ReadFile("/etc/hosts"); err != nil {
			t.Fatal(err)
		}
		file, err := os.OpenFile("/etc/hosts", os.O_WRONLY, 0)
		if file != nil {
			_ = file.Close()
		}
		if !errors.Is(err, syscall.EACCES) {
			t.Fatalf("write = %v", err)
		}
		if _, err := os.ReadFile("/etc/passwd"); !errors.Is(err, syscall.ENOENT) {
			t.Fatalf("hidden read = %v", err)
		}
		if err := Unveil("/etc", "r"); !errors.Is(err, syscall.EPERM) {
			t.Fatalf("locked widening = %v", err)
		}
		runtimeWork(t)
	case "unix":
		unixWork(t)
	case "exec-empty", "exec-preserve":
		// The research CLI runs a Go runtime workload; startup needs rpath/proc.
		profile := "stdio rpath proc"
		if err := Pledge("stdio rpath proc exec", &profile); err != nil {
			t.Fatal(err)
		}
		var next *string
		if mode == "exec-empty" {
			empty := ""
			next = &empty
		}
		if err := Pledge("stdio rpath proc exec", next); err != nil {
			t.Fatal(err)
		}
		fmt.Println("confinement-applied")
		if err := syscall.Exec("/home/arxwall-native/go-probe", []string{"go-probe", "runtime"}, []string{"PATH=/bin:/usr/bin", "TZ=UTC"}); err != nil {
			t.Fatal(err)
		}
		t.Fatal("exec returned")
	default:
		t.Fatal("unknown test child mode")
	}
	fmt.Println("binding-case-passed")
}

func runtimeWork(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Go(func() {
			for j := 0; j < 128; j++ {
				value := make([]byte, 16<<10)
				value[j] = byte(j)
				time.Sleep(time.Millisecond)
				runtime.KeepAlive(value)
			}
		})
	}
	wg.Wait()
	runtime.GC()
	if runtime.NumGoroutine() < 1 {
		t.Fatal("runtime invariant")
	}
}

func unixWork(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "arx-unix-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "socket")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	// Limit creation/cleanup to this synthetic directory. No inet/exec/proc promises.
	if err := Unveil(dir, "rwc"); err != nil {
		t.Fatal(err)
	}
	if err := LockUnveil(); err != nil {
		t.Fatal(err)
	}
	if err := Pledge("stdio unix rpath wpath cpath", nil); err != nil {
		t.Fatal(err)
	}
	if err := listener.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatal(err)
	}
	errch := make(chan error, 1)
	go func() {
		conn, err := net.DialTimeout("unix", path, 20*time.Second)
		if err == nil {
			err = conn.SetDeadline(time.Now().Add(20 * time.Second))
			if err == nil {
				_, err = conn.Write([]byte("x"))
			}
			_ = conn.Close()
		}
		errch <- err
	}()
	conn, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	identity, err := PeerIdentity(conn)
	if err != nil || identity.UID != uint32(os.Geteuid()) || identity.GID != uint32(os.Getegid()) {
		t.Fatalf("confined credentials: %+v, %v", identity, err)
	}
	if err := conn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var buffer [1]byte
	if n, err := conn.Read(buffer[:]); n != 1 || err != nil || buffer[0] != 'x' {
		t.Fatalf("Unix transfer = %d %v", n, err)
	}
	if err := <-errch; err != nil {
		t.Fatal(err)
	}
	runtimeWork(t)
}
