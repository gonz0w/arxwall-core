//go:build openbsd && cgo

// SPDX-License-Identifier: BSD-3-Clause

package pfhelper

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/arxwall-core/internal/platform/openbsd"
)

var nativeSocket = flag.String("helper-socket", "", "disposable helper fixture")
var nativeCase = flag.String("helper-case", "", "disposable client case")

func exchange(path string, packet, oob []byte) (Response, error) {
	conn, err := net.DialTimeout("unixpacket", path, 5*time.Second)
	if err != nil {
		return Response{}, err
	}
	defer conn.Close()
	unix := conn.(*net.UnixConn)
	if err := unix.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return Response{}, err
	}
	if len(packet) > 0 {
		_, _, _ = unix.WriteMsgUnix(packet, oob, nil)
	}
	data := make([]byte, MaxResponseBytes+1)
	n, _, flags, _, err := unix.ReadMsgUnix(data, make([]byte, 128))
	if err != nil {
		return Response{}, err
	}
	if flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 || n > MaxResponseBytes {
		return Response{}, ErrRequest
	}
	var response Response
	if err := json.Unmarshal(data[:n], &response); err != nil {
		return Response{}, err
	}
	return response, nil
}

func TestNativePFHelper(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Fatal("requires isolated root fixture")
	}
	initial := independentPF(t)
	dir, err := os.MkdirTemp("/tmp", "arx-pfh-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chown(dir, 0, 32767); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0710); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "socket")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/home/arxwall-helper/launcher", "-test.run=^TestNativeServerChild$", "-test.v", "-helper-socket="+path)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); _ = cmd.Wait() }()
	// Root has filesystem access but is not the configured Core UID.
	var response Response
	readyDeadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(readyDeadline) {
		response, err = exchange(path, nil, nil)
		if err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil || response.Status != "unauthorized" || response.PF != nil {
		t.Fatalf("wrong UID denial: %+v %v", response, err)
	}
	for _, mode := range []string{"ready", "unknown-field", "duplicate", "operation", "oversized", "passed-fd", "fd-pressure", "idle"} {
		t.Run(mode, func(t *testing.T) {
			for attempt := 0; attempt < 5; attempt++ {
				before := independentPF(t)
				client := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestNativeClientChild$", "-test.v", "-helper-socket="+path, "-helper-case="+mode)
				client.Env = []string{"PATH=/bin:/usr/bin", "TZ=UTC", "ARX_HELPER_CHILD=1"}
				client.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 32767, Gid: 32767, Groups: []uint32{}}}
				out, err := client.CombinedOutput()
				if err != nil {
					t.Fatalf("native client failed: %v\n%s", err, out)
				}
				if mode != "ready" {
					return
				}
				after := independentPF(t)
				if before != after {
					continue
				} // Active SSH states can legitimately expire between reads.
				for _, line := range strings.Split(string(out), "\n") {
					if strings.HasPrefix(line, "helper-facts ") {
						var actual openbsd.PFStatus
						if json.Unmarshal([]byte(strings.TrimPrefix(line, "helper-facts ")), &actual) != nil || actual != before {
							t.Fatalf("native facts differ from stable independent reads: %+v versus %+v", actual, before)
						}
						t.Logf("independent PF facts matched: enabled=%t states=%d", actual.Enabled, actual.StateCount)
						return
					}
				}
				t.Fatal("helper facts missing from native client")
			}
			t.Fatal("independent fixture reads never stabilized")
		})
	}
	if independentPF(t).Enabled != initial.Enabled {
		t.Fatal("PF enabled status changed")
	}
}

func independentPF(t *testing.T) openbsd.PFStatus {
	t.Helper()
	out, err := exec.Command("/sbin/pfctl", "-s", "info").Output()
	if err != nil {
		t.Fatal(err)
	}
	var result openbsd.PFStatus
	var enabled, entries bool
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "Status:" {
			if fields[1] != "Enabled" && fields[1] != "Disabled" {
				t.Fatal("unknown PF status format")
			}
			result.Enabled = fields[1] == "Enabled"
			enabled = true
		}
		if len(fields) == 3 && fields[0] == "current" && fields[1] == "entries" {
			value, err := strconv.ParseUint(fields[2], 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			result.StateCount = value
			entries = true
		}
	}
	if !enabled || !entries {
		t.Fatal("independent PF facts missing")
	}
	return result
}

func TestNativeServerChild(t *testing.T) {
	if os.Getenv("ARX_HELPER_CHILD") == "" {
		t.Skip("subprocess entry point")
	}
	// The launcher has installed hard limits and closed inherited descriptors.
	config := Config{SocketPath: *nativeSocket, CallerUID: 32767, CallerGID: 32767, WorkerUID: 32766, WorkerGID: 32766}
	reader, err := openbsd.OpenPF()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reader.ReadStatus(); err != nil {
		t.Fatal(err)
	}
	_ = reader.Close()
	if err := Run(context.Background(), config); err != nil {
		t.Fatal(err)
	}
}

func TestNativeClientChild(t *testing.T) {
	if os.Getenv("ARX_HELPER_CHILD") == "" {
		t.Skip("subprocess entry point")
	}
	packet := []byte(`{"version":1,"operation":"pf-status"}`)
	var oob []byte
	mode := *nativeCase
	want := "invalid-request"
	switch mode {
	case "ready":
		want = "ready"
	case "unknown-field":
		packet = []byte(`{"version":1,"operation":"pf-status","path":"/dev/pf"}`)
	case "duplicate":
		packet = []byte(`{"version":1,"version":1,"operation":"pf-status"}`)
	case "operation":
		packet = []byte(`{"version":1,"operation":"pfctl -d"}`)
	case "oversized":
		packet = make([]byte, 1024)
	case "passed-fd", "fd-pressure":
		file, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		fds := []int{int(file.Fd())}
		if mode == "fd-pressure" {
			for len(fds) < 64 {
				fds = append(fds, int(file.Fd()))
			}
		}
		oob = syscall.UnixRights(fds...)
	case "idle":
		packet = nil
		want = "closed"
	default:
		t.Fatal("unknown native client case")
	}
	count := 1
	if mode == "fd-pressure" {
		count = 16
	}
	for i := 0; i < count; i++ {
		response, err := exchange(*nativeSocket, packet, oob)
		if mode == "idle" {
			if err == nil {
				t.Fatal("idle session survived deadline")
			}
			continue
		}
		if err != nil || response.Version != Version || response.Status != want || (response.PF != nil) != (want == "ready") {
			t.Fatalf("native response: %+v %v", response, err)
		}
		if want == "ready" {
			data, err := json.Marshal(response.PF)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = os.Stdout.WriteString("helper-facts " + string(data) + "\n")
		}
	}
	response, err := exchange(*nativeSocket, []byte(`{"version":1,"operation":"pf-status"}`), nil)
	if err != nil || response.Status != "ready" {
		t.Fatalf("helper unhealthy after rejection: %+v %v", response, err)
	}
}

func TestNativePermanentPrivilegeDrop(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Fatal("requires isolated root fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	file, err := os.CreateTemp("/tmp", "arx-inherited-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if _, err := file.WriteString("arx-inherited-marker"); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "/home/arxwall-helper/launcher", "-test.run=^TestNativePrivilegeChild$", "-test.v")
	cmd.ExtraFiles = []*os.File{file}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("privilege startup failed: %v\n%s", err, out)
	}
}

func TestNativeSocketParentRefusals(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Fatal("requires isolated root fixture")
	}
	dir, err := os.MkdirTemp("/tmp", "arx-parent-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chown(dir, 0, 32767); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0710); err != nil {
		t.Fatal(err)
	}
	if err := secureParent(dir, 32767); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0730); err != nil {
		t.Fatal(err)
	}
	if err := secureParent(dir, 32767); err == nil {
		t.Fatal("writable parent accepted")
	}
	if err := os.Chmod(dir, 0710); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(dir, 32767, 32767); err != nil {
		t.Fatal(err)
	}
	if err := secureParent(dir, 32767); err == nil {
		t.Fatal("non-root parent accepted")
	}
	if err := os.Chown(dir, 0, 32767); err != nil {
		t.Fatal(err)
	}
	alias := dir + "-alias"
	if err := os.Symlink(dir, alias); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(alias)
	if err := secureParent(alias, 32767); err == nil {
		t.Fatal("symlink parent accepted")
	}
}

func TestNativePrivilegeChild(t *testing.T) {
	if os.Getenv("ARX_HELPER_CHILD") == "" {
		t.Skip("subprocess entry point")
	}
	buffer := make([]byte, 64)
	n, _ := syscall.Pread(3, buffer, 0)
	if n > 0 && strings.Contains(string(buffer[:n]), "arx-inherited-marker") {
		t.Fatal("inherited descriptor survived launcher")
	}
	reader, err := openbsd.OpenPF()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if err := openbsd.DropPrivileges(32766, 32766); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Setuid(0); !errors.Is(err, syscall.EPERM) {
		t.Fatalf("root regained: %v", err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Go(func() {
			if os.Getuid() != 32766 || os.Geteuid() != 32766 || os.Getgid() != 32766 || os.Getegid() != 32766 {
				t.Error("thread identity did not drop")
			}
		})
	}
	wg.Wait()
	groups, err := syscall.Getgroups()
	if err != nil || len(groups) != 0 {
		t.Fatalf("supplementary groups retained: %v %v", groups, err)
	}
	if _, err := reader.ReadStatus(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Open("/dev/pf"); !errors.Is(err, syscall.EACCES) {
		t.Fatalf("unprivileged device reopen: %v", err)
	}
	if err := openbsd.Unveil("/dev/pf", ""); err != nil {
		t.Fatal(err)
	}
	if err := openbsd.LockUnveil(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile("/etc/hosts"); !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("hidden path = %v", err)
	}
	if err := openbsd.Pledge("stdio unix recvfd pf", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.ReadStatus(); err != nil {
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.ReadStatus(); !errors.Is(err, openbsd.ErrInvalidInput) {
		t.Fatal("closed PF descriptor read")
	}
	_, _ = os.Stdout.WriteString("privilege-and-confinement-passed " + strconv.Itoa(os.Geteuid()) + "\n")
}
