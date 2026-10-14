//go:build openbsd && cgo

// SPDX-License-Identifier: BSD-3-Clause
package pfruleworker

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"
)

var transportFixture = flag.Bool("rule-transport-fixture", false, "prepared disposable connected transport fixture")
var transportChild = flag.String("rule-transport-child", "", "disposable client/server entry")
var transportPath = flag.String("rule-transport-path", "", "disposable socket fixture")

func transportChildCommand(ctx context.Context, mode, path string, uid uint32) *exec.Cmd {
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestNativeTransportChild$", "-rule-transport-child="+mode, "-rule-transport-path="+path)
	cmd.Env = []string{"PATH=/bin:/usr/bin", "TZ=UTC"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid, Groups: []uint32{}}}
	return cmd
}

func transportListener(t *testing.T) (*net.UnixListener, string) {
	return transportListenerNetwork(t, "unix")
}

func transportListenerNetwork(t *testing.T, network string) (*net.UnixListener, string) {
	t.Helper()
	directory := transportTempDir(t)
	if os.Chmod(directory, 0755) != nil {
		t.Fatal("fixture directory")
	}
	path := filepath.Join(directory, "socket")
	listener, err := net.ListenUnix(network, &net.UnixAddr{Name: path, Net: network})
	if err != nil {
		t.Fatal(err)
	}
	if os.Chmod(path, 0666) != nil {
		t.Fatal("fixture socket")
	}
	t.Cleanup(func() { _ = listener.Close() })
	return listener, path
}

func transportDescriptors() int {
	count := 0
	for fd := 0; fd < 512; fd++ {
		if _, _, err := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0); err == 0 {
			count++
		}
	}
	return count
}

func TestNativeTransportChild(t *testing.T) {
	mode := *transportChild
	if mode == "" {
		t.Skip("disposable subprocess entry")
	}
	if mode == "wrong-server" {
		listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: *transportPath, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		if os.Chmod(*transportPath, 0666) != nil {
			t.Fatal("fixture server permissions")
		}
		fmt.Println("ready")
		_ = listener.SetDeadline(time.Now().Add(20 * time.Second))
		for i := 0; i < 17; i++ {
			conn, err := listener.AcceptUnix()
			if err != nil {
				t.Fatal(err)
			}
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			data, err := io.ReadAll(conn)
			conn.Close()
			if err != nil || len(data) != 0 {
				t.Fatal("request before root authority check", err)
			}
		}
		os.Exit(0)
	}
	if len(mode) > 4 && mode[:4] == "raw:" {
		network := "unix"
		if mode == "raw:packet" || mode == "packet" {
			network = "unixpacket"
		}
		conn, err := net.DialUnix(network, nil, &net.UnixAddr{Name: *transportPath, Net: network})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
		request := []byte(Request)
		var rights []byte
		switch mode[4:] {
		case "empty":
			request = nil
		case "version":
			request = []byte(`{"version":2,"operation":"pf-rules"}`)
		case "operation":
			request = []byte(`{"version":1,"operation":"pf-status"}`)
		case "duplicate":
			request = []byte(`{"version":1,"version":1,"operation":"pf-rules"}`)
		case "trailing":
			request = append(request, '\n')
		case "oversized":
			request = bytes.Repeat([]byte("x"), 129)
		case "rights", "many-rights", "pressure-rights", "kernel-rights":
			file, err := os.Open(os.DevNull)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			count := 1
			if mode[4:] == "many-rights" {
				count = 124
			}
			if mode[4:] == "pressure-rights" {
				count = 125
			}
			if mode[4:] == "kernel-rights" {
				count = 128
			}
			fds := make([]int, count)
			for i := range fds {
				fds[i] = int(file.Fd())
			}
			rights = syscall.UnixRights(fds...)
		}
		// Permitted request cases must demonstrate complete actual sends. Early
		// authority/type refusals may close before a complete otherwise-valid request.
		authorized := os.Getuid() == 65534 && os.Geteuid() == 65534 && os.Getgid() == 65534 && os.Getegid() == 65534 && network == "unix"
		write := func(data, control []byte) (int, int, error) { return conn.WriteMsgUnix(data, control, nil) }
		if authorized {
			if mode[4:] == "kernel-rights" {
				n, oob, err := write(request, rights)
				if !errors.Is(err, syscall.E2BIG) || n > 0 || oob != 0 {
					t.Fatal("128-right kernel send boundary", n, oob, err)
				}
				// A subsequent exact request must admit: failed kernel send must
				// not have delivered payload/rights or poisoned this connection.
				rights = nil
				fmt.Println("kernel-rights-refused-before-delivery")
			}
			if mode[4:] == "fragment" {
				for _, value := range request {
					if n, err := conn.Write([]byte{value}); err != nil || n != 1 {
						t.Fatal("fragment transfer", n, err)
					}
					time.Sleep(time.Millisecond)
				}
			} else if len(request) > 0 {
				if err := transportFixtureSend(write, request, rights); err != nil {
					t.Fatal("request transfer", err)
				}
			}
			if mode[4:] != "stall" {
				if err := conn.CloseWrite(); err != nil {
					t.Fatal("request write EOF", err)
				}
			}
		} else {
			// Keep the request valid: an empty request could hide a missing peer
			// check. Only the known early-close errors may prevent actual send.
			err := transportFixtureSend(write, request, nil)
			if err != nil && !errors.Is(err, syscall.EPIPE) && !errors.Is(err, syscall.ECONNRESET) && !errors.Is(err, syscall.ENOTCONN) {
				t.Fatal("authority request transfer", err)
			}
			_ = conn.CloseWrite()
		}
		data, err := io.ReadAll(conn)
		// Immediate refusal may reset queued request bytes. Neither reset nor EOF
		// can carry facts; success fixtures must close normally with no response.
		if len(data) != 0 || (err != nil && !errors.Is(err, syscall.ECONNRESET)) {
			t.Fatal("admission failure emitted facts", err)
		}
		os.Exit(0)
	}
	check := func() {
		t.Helper()
		network := "unix"
		if mode == "raw:packet" || mode == "packet" {
			network = "unixpacket"
		}
		conn, err := net.DialUnix(network, nil, &net.UnixAddr{Name: *transportPath, Net: network})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		if mode == "no-eof" {
			cancel()
			ctx, cancel = context.WithTimeout(context.Background(), 300*time.Millisecond)
		}
		facts, err := ReadConnected(ctx, conn)
		cancel()
		switch mode {
		case "actual":
			if err != nil || facts.Scanned != 5 || len(facts.Counters) != 3 {
				t.Fatal("actual connected read", err)
			}
			data, err := Encode(facts)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = os.Stdout.Write(data)
			os.Exit(0)
		case "ready", "large":
			want, _ := Decode(transportFrame(t, mode == "large"))
			data, _ := Encode(facts)
			expected, _ := Encode(want)
			if err != nil || !bytes.Equal(data, expected) {
				t.Fatal("native stream precision", err)
			}
		default:
			expected := map[string]error{"rights": ErrFrame, "many-rights": ErrFrame, "malformed": ErrFrame, "overflow": ErrWorkerLimit, "empty": ErrTransport, "bad-peer": ErrPeer, "packet": ErrPeer, "no-eof": context.DeadlineExceeded}[mode]
			if expected == nil || !errors.Is(err, expected) || facts.Counters != nil || facts.Scope != "" {
				t.Fatal("native response acquired facts", err)
			}
		}
	}
	check() // Warm Go's poller before counting descriptors.
	before := transportDescriptors()
	loops := 16
	if mode == "no-eof" {
		loops = 1
	}
	for i := 0; i < loops; i++ {
		check()
	}
	if transportDescriptors() != before {
		t.Fatal("connected client descriptor leak")
	}
	os.Exit(0)
}

func TestNativeRuleTransport(t *testing.T) {
	if !*transportFixture {
		t.Skip("prepared disposable transport fixture")
	}
	if os.Geteuid() != 0 {
		t.Fatal("requires root fixture controller")
	}
	// The admission-only entry is linked without any PF or startup implementation.
	// Its successful exit establishes exact admission before those capabilities.
	for _, item := range []struct {
		mode string
		uid  uint32
		code int
	}{
		{"raw:exact", 65534, 0}, {"raw:fragment", 65534, 0}, {"raw:empty", 65534, 71},
		{"raw:version", 65534, 71}, {"raw:operation", 65534, 71}, {"raw:duplicate", 65534, 71},
		{"raw:trailing", 65534, 71}, {"raw:oversized", 65534, 71}, {"raw:rights", 65534, 71},
		{"raw:many-rights", 65534, 71}, {"raw:pressure-rights", 65534, 71}, {"raw:kernel-rights", 65534, 0}, {"raw:stall", 65534, 72}, {"raw:exact", 32764, 71}, {"raw:wrong-gid", 65534, 71}, {"raw:exact", 0, 71}, {"raw:packet", 65534, 71},
	} {
		network := "unix"
		if item.mode == "raw:packet" {
			network = "unixpacket"
		}
		listener, path := transportListenerNetwork(t, network)
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		child := transportChildCommand(ctx, item.mode, path, item.uid)
		if item.mode == "raw:wrong-gid" {
			child.SysProcAttr.Credential.Gid = 32764
		}
		var childOutput bytes.Buffer
		child.Stdout = &childOutput
		child.Stderr = &childOutput
		if err := child.Start(); err != nil {
			t.Fatal(err)
		}
		_ = listener.SetDeadline(time.Now().Add(6 * time.Second))
		conn, err := listener.AcceptUnix()
		if err != nil {
			t.Fatal(err)
		}
		file, err := conn.File()
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
		command := exec.CommandContext(ctx, "/home/arxwall-transport/admission")
		command.ExtraFiles = []*os.File{file}
		out, err := command.Output()
		file.Close()
		code := 0
		if err != nil {
			var exit *exec.ExitError
			if !errors.As(err, &exit) {
				t.Fatal("admission execution", err)
			}
			code = exit.ExitCode()
		}
		childErr := child.Wait()
		cancel()
		listener.Close()
		if item.mode == "raw:kernel-rights" && childOutput.String() != "kernel-rights-refused-before-delivery\n" {
			t.Fatal("kernel refusal evidence missing", childOutput.String())
		}
		if code != item.code || childErr != nil || (code == 0 && string(out) != "admitted\n") || (code != 0 && len(out) != 0) {
			t.Fatalf("admission %s uid %d: code %d want %d child %v %s", item.mode, item.uid, code, item.code, childErr, childOutput.Bytes())
		}
	}
	// Missing, non-socket and listening FD profiles must fail without admission.
	for _, kind := range []string{"missing", "regular", "listener"} {
		command := exec.Command("/home/arxwall-transport/admission")
		var file *os.File
		if kind == "regular" {
			var err error
			file, err = os.Open(os.DevNull)
			if err != nil {
				t.Fatal(err)
			}
		}
		if kind == "listener" {
			listener, _ := transportListener(t)
			var err error
			file, err = listener.File()
			if err != nil {
				t.Fatal(err)
			}
		}
		if file != nil {
			command.ExtraFiles = []*os.File{file}
		}
		out, err := command.Output()
		if file != nil {
			file.Close()
		}
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 71 || len(out) != 0 {
			t.Fatal("invalid FD admitted", kind, err)
		}
	}
	t.Log("RULE-TRANSPORT-01 exact fragmented request and peer/FD/ancillary/deadline refusals before PF passed")
	t.Log("RULE-TRANSPORT-05 complete native admission sends for one/124/125 rights refused before PF passed")
	t.Log("RULE-TRANSPORT-06 native 128-right sender E2BIG followed by exact successful admission passed")
	before := oracle(t)
	listener, path := transportListener(t)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	child := transportChildCommand(ctx, "actual", path, 65534)
	var data bytes.Buffer
	child.Stdout = &data
	var diagnostic bytes.Buffer
	child.Stderr = &diagnostic
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	_ = listener.SetDeadline(time.Now().Add(6 * time.Second))
	conn, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	file, err := conn.File()
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	command := exec.CommandContext(ctx, "/home/arxwall-transport/launcher")
	command.ExtraFiles = []*os.File{file}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	file.Close()
	if err := command.Wait(); err != nil {
		t.Fatal("connected launch", err)
	}
	if err := child.Wait(); err != nil {
		t.Fatalf("connected client %v %s", err, diagnostic.Bytes())
	}
	actual, err := Decode(data.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	checkOracle(t, before, actual, oracle(t))
	// Source/group cleanup is still independently checked after connected output.
	out, err := exec.Command("/bin/ps", "-ax", "-o", "uid=,pid=").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range bytes.Split(out, []byte("\n")) {
		fields := bytes.Fields(line)
		if len(fields) == 2 && string(fields[0]) == "32765" {
			t.Fatal("worker survived connected completion")
		}
	}
	t.Log("RULE-TRANSPORT-02 native root peer, actual fixed worker and independent counters matched after cleanup")
}

func TestNativeConnectedClientBoundary(t *testing.T) {
	if !*transportFixture {
		t.Skip("prepared disposable transport fixture")
	}
	if os.Geteuid() != 0 {
		t.Fatal("root fixture controller required")
	}
	// Root clients are refused before issuing any bytes.
	rootListener, rootPath := transportListener(t)
	rootConn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: rootPath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	if facts, err := ReadConnected(context.Background(), rootConn); !errors.Is(err, ErrClient) || facts.Counters != nil {
		t.Fatal("root client accepted", err)
	}
	rootListener.Close()
	for _, mode := range []string{"ready", "large", "empty", "malformed", "overflow", "rights", "many-rights", "no-eof", "packet"} {
		network := "unix"
		if mode == "packet" {
			network = "unixpacket"
		}
		listener, path := transportListenerNetwork(t, network)
		frame := transportFrame(t, mode == "large")
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		var wg sync.WaitGroup
		sends := make(chan error, 17)
		done := make(chan struct{})
		file, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			defer close(done)
			for {
				conn, err := listener.AcceptUnix()
				if err != nil {
					return
				}
				wg.Add(1)
				go func() {
					defer wg.Done()
					defer conn.Close()
					_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
					request, err := io.ReadAll(io.LimitReader(conn, 129))
					if err != nil || string(request) != Request {
						if mode == "rights" || mode == "many-rights" {
							sends <- errors.New("reply fixture request incomplete")
						}
						return
					}
					data := frame
					var rights []byte
					switch mode {
					case "empty":
						data = nil
					case "malformed":
						data = []byte(`{"version":1}`)
					case "overflow":
						data = bytes.Repeat([]byte("x"), MaxFrameBytes+1)
					case "rights", "many-rights":
						count := 1
						if mode == "many-rights" {
							count = 64
						}
						fds := make([]int, count)
						for i := range fds {
							fds[i] = int(file.Fd())
						}
						rights = syscall.UnixRights(fds...)
					}
					if rights != nil {
						sends <- transportFixtureSend(func(data, control []byte) (int, int, error) { return conn.WriteMsgUnix(data, control, nil) }, data, rights)
					} else {
						for len(data) > 0 {
							size := min(len(data), 701)
							if _, err := conn.Write(data[:size]); err != nil {
								break
							}
							data = data[size:]
						}
					}
					if mode == "no-eof" {
						time.Sleep(800 * time.Millisecond)
					}
				}()
			}
		}()
		output, childErr := transportChildCommand(ctx, mode, path, 65534).CombinedOutput()
		listener.Close()
		<-done
		wg.Wait()
		if mode == "rights" || mode == "many-rights" {
			close(sends)
			count := 0
			for err := range sends {
				count++
				if err != nil {
					t.Error("reply rights transfer", err)
				}
			}
			if count != 17 {
				t.Errorf("reply rights transfer count %d want 17", count)
			}
		}
		file.Close()
		cancel()
		if childErr != nil {
			t.Fatalf("native client %s %v %s", mode, childErr, output)
		}
	}
	// The listener must bind as the wrong UID; passing a root-bound listener to a
	// dropped server would still authenticate its recorded root bind-time identity.
	directory := transportTempDir(t)
	if os.Chmod(directory, 0777) != nil {
		t.Fatal("wrong-peer fixture directory")
	}
	path := filepath.Join(directory, "socket")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	server := transportChildCommand(ctx, "wrong-server", path, 32764)
	pipe, err := server.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var diagnostic bytes.Buffer
	server.Stderr = &diagnostic
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(pipe).ReadString('\n')
	if err != nil || line != "ready\n" {
		t.Fatal("wrong-peer server startup", err)
	}
	output, err := transportChildCommand(ctx, "bad-peer", path, 65534).CombinedOutput()
	if err != nil {
		t.Fatalf("wrong peer client %v %s", err, output)
	}
	if err := server.Wait(); err != nil {
		t.Fatalf("wrong peer server %v %s", err, diagnostic.Bytes())
	}
	t.Log("RULE-TRANSPORT-03 fragmented large/precise replies, EOF/budget/frame refusals and no ancillary FD leaks passed")
	t.Log("RULE-TRANSPORT-04 root client and non-root bind-time server refused before request bytes")
	t.Log("RULE-TRANSPORT-07 all 17 one-right and 17 64-right native replies fully sent and client descriptors restored passed")
}
