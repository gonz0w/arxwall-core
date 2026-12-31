// SPDX-License-Identifier: BSD-3-Clause

package pfhelper

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/arxwall-core/internal/platform/openbsd"
)

type fixtureReader struct {
	calls atomic.Int32
	err   error
	block bool
}

func (r *fixtureReader) ReadStatus() (openbsd.PFStatus, error) {
	r.calls.Add(1)
	if r.block {
		select {}
	}
	return openbsd.PFStatus{Enabled: true, StateCount: 42}, r.err
}

// Portable component tests use a stream socket solely to exercise recvmsg and
// admission. Native tests require the actual OpenBSD seqpacket transport.
func streamFixture(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	dir, err := os.MkdirTemp("", "pfh-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "socket")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	server, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	return client, server
}

func componentCase(t *testing.T, uid uint32, identityErr error, packet, oob []byte, reader *fixtureReader) Response {
	t.Helper()
	client, conn := streamFixture(t)
	s := newServer(12345, reader)
	s.identity = func(*net.UnixConn) (openbsd.Identity, error) { return openbsd.Identity{UID: uid}, identityErr }
	done := make(chan error, 1)
	go func() { done <- s.handle(conn); _ = conn.Close() }()
	if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if len(packet) > 0 || len(oob) > 0 {
		if _, _, err := client.WriteMsgUnix(packet, oob, nil); err != nil && uid == 12345 && identityErr == nil {
			t.Fatal(err)
		}
	}
	data, err := io.ReadAll(io.LimitReader(client, MaxResponseBytes+1))
	if err != nil {
		t.Fatal(err)
	}
	var response Response
	if len(data) > MaxResponseBytes || json.Unmarshal(data, &response) != nil {
		t.Fatalf("invalid bounded response: %q", data)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	return response
}

func TestCallerDeniedBeforeReadOrExecution(t *testing.T) {
	for _, identityErr := range []error{nil, openbsd.ErrUnavailable} {
		reader := new(fixtureReader)
		response := componentCase(t, 54321, identityErr, nil, nil, reader)
		if response.Status != "unauthorized" || response.PF != nil || reader.calls.Load() != 0 {
			t.Fatalf("denial executed native read: %+v", response)
		}
	}
}

func TestInvalidRequestsNeverReadPF(t *testing.T) {
	for _, packet := range [][]byte{[]byte(`{"version":1,"operation":"pf-status","path":"/dev/pf"}`), []byte(`{"version":1,"operation":"pf-flush"}`), make([]byte, 129)} {
		reader := new(fixtureReader)
		response := componentCase(t, 12345, nil, packet, nil, reader)
		if response.Status != "invalid-request" || response.PF != nil || reader.calls.Load() != 0 {
			t.Fatalf("invalid request reached PF: %+v", response)
		}
	}
}

func TestPassedDescriptorIsClosedAndRejected(t *testing.T) {
	file, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	reader := new(fixtureReader)
	response := componentCase(t, 12345, nil, []byte(`{"version":1,"operation":"pf-status"}`), syscall.UnixRights(int(file.Fd())), reader)
	if response.Status != "invalid-request" || response.PF != nil || reader.calls.Load() != 0 {
		t.Fatalf("passed FD reached PF: %+v", response)
	}
	// The sender's descriptor remains valid; only the received duplicate is closed.
	if _, err := file.Stat(); err != nil {
		t.Fatal(err)
	}
}

func TestNativeFailureHasNoFabricatedFacts(t *testing.T) {
	for nativeErr, status := range map[error]string{nil: "ready", syscall.EACCES: "permission-denied", openbsd.ErrUnavailable: "unsupported", errors.New("fixture-private-diagnostic"): "native-error"} {
		reader := &fixtureReader{err: nativeErr}
		response := componentCase(t, 12345, nil, []byte(`{"version":1,"operation":"pf-status"}`), nil, reader)
		if response.Status != status || reader.calls.Load() != 1 || ((response.PF == nil) != (nativeErr != nil)) {
			t.Fatalf("failure facts: %+v", response)
		}
		if nativeErr == nil && response.PF.StateCount != 42 {
			t.Fatal("lost native facts")
		}
	}
}

func TestIdleConnectionHasBoundedDeadline(t *testing.T) {
	client, conn := streamFixture(t)
	s := newServer(12345, new(fixtureReader))
	s.deadline = 30 * time.Millisecond
	s.identity = func(*net.UnixConn) (openbsd.Identity, error) { return openbsd.Identity{UID: 12345}, nil }
	start := time.Now()
	done := make(chan error, 1)
	go func() { done <- s.handle(conn); _ = conn.Close() }()
	if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	_, err := io.ReadAll(client)
	if err != nil || time.Since(start) > time.Second {
		t.Fatalf("idle request did not close: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestWatchdogKillsStalledHelper(t *testing.T) {
	for _, mode := range []string{"read", "ancillary"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestWatchdogChild$")
			cmd.Env = []string{"PATH=/bin:/usr/bin", "ARX_WATCHDOG_CHILD=" + mode}
			output, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if ctx.Err() != nil || !errors.As(err, &exit) || exit.ExitCode() != 70 {
				t.Fatalf("stalled helper survived watchdog: %v\n%s", err, output)
			}
		})
	}
}

func TestWatchdogChild(t *testing.T) {
	mode := os.Getenv("ARX_WATCHDOG_CHILD")
	if mode == "" {
		t.Skip("subprocess entry point")
	}
	client, conn := streamFixture(t)
	reader := &fixtureReader{block: mode == "read"}
	s := newServer(12345, reader)
	s.deadline = 30 * time.Millisecond
	s.identity = func(*net.UnixConn) (openbsd.Identity, error) { return openbsd.Identity{UID: 12345}, nil }
	var oob []byte
	if mode == "ancillary" {
		file, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		oob = syscall.UnixRights(int(file.Fd()))
		s.closeAncillary = func([]byte) error { select {} }
	}
	// Queue the complete request before handle starts its deadline. A delayed
	// writer could otherwise exhaust the budget before the stall is reached.
	request := []byte(`{"version":1,"operation":"pf-status"}`)
	if err := client.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	n, control, err := client.WriteMsgUnix(request, oob, nil)
	if err != nil || n != len(request) || control != len(oob) {
		t.Fatalf("watchdog setup: request=%d control=%d err=%v", n, control, err)
	}
	start := time.Now()
	err = s.handle(conn)
	t.Fatalf("watchdog returned: mode=%s elapsed=%s reads=%d err=%v", mode, time.Since(start), reader.calls.Load(), err)
}

func TestDescriptorCleanupErrorsAreFatalAndStillCloseOtherRights(t *testing.T) {
	var closed []int
	err := closeRightsWith(syscall.UnixRights(20, 21), func(fd int) error {
		closed = append(closed, fd)
		if fd == 20 {
			return syscall.EIO
		}
		return nil
	})
	if err == nil || len(closed) != 2 || closed[0] != 20 || closed[1] != 21 {
		t.Fatalf("cleanup failure was ignored or remaining rights skipped: %v %v", closed, err)
	}
}
