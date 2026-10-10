//go:build openbsd && cgo

// SPDX-License-Identifier: BSD-3-Clause
package pfruleworker

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/arxwall-core/internal/platform/openbsd"
)

const listenerSocketDir = "/home/arxwall-listener-socket"
const listenerStateDir = "/home/arxwall-listener-state"
const listenerBinDir = "/home/arxwall-listener-bin"
const listenerSocket = listenerSocketDir + "/read.sock"
const listenerState = listenerStateDir + "/dispatch.state"
const listenerImage = listenerBinDir + "/arxwall-rule-read"
const listenerFixtureDir = "/home/arxwall-listener-fixtures"

var listenerFixture = flag.Bool("rule-listener-fixture", false, "prepared disposable foreground listener fixture")
var listenerClient = flag.String("rule-listener-client", "", "disposable listener caller")

func TestNativeListenerClient(t *testing.T) {
	if *listenerClient == "" {
		t.Skip("disposable caller entry")
	}
	mode := *listenerClient
	if mode == "raw-hang" {
		conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: listenerSocket, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(18 * time.Second))
		if _, err := conn.Write([]byte(Request)); err != nil {
			t.Fatal(err)
		}
		_ = conn.CloseWrite()
		data, err := io.ReadAll(conn)
		if len(data) != 0 || (err != nil && !errors.Is(err, syscall.ECONNRESET)) {
			t.Fatal("failed dispatch emitted data", err)
		}
		os.Exit(0)
	}
	reads := 1
	if mode == "series" {
		reads = 4
	}
	facts := make([]openbsd.PFRules, 0, reads)
	for i := 0; i < reads; i++ {
		conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: listenerSocket, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		actual, err := ReadConnected(context.Background(), conn)
		if err != nil {
			t.Fatal("listener read", err)
		}
		if mode == "empty" {
			if actual.Scanned != 0 || len(actual.Counters) != 0 {
				t.Fatal("wrong synthetic completion")
			}
		} else if actual.Scanned != 5 || len(actual.Counters) != 3 {
			t.Fatal("wrong actual facts")
		}
		facts = append(facts, actual)
	}
	data, err := json.Marshal(facts)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = os.Stdout.Write(data)
	os.Exit(0)
}

func listenerCaller(ctx context.Context, mode string) *exec.Cmd {
	command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestNativeListenerClient$", "-rule-listener-client="+mode)
	command.Env = []string{"PATH=/bin:/usr/bin"}
	command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534, Groups: []uint32{}}}
	return command
}

func listenerWait(t *testing.T, predicate func() bool, label string) {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for !predicate() {
		if time.Now().After(deadline) {
			t.Fatal("listener wait: " + label)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func listenerMark(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(listenerState)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func listenerChildren(t *testing.T, parent int) []int {
	t.Helper()
	out, err := exec.Command("/bin/ps", "-ax", "-o", "pid=,ppid=").Output()
	if err != nil {
		t.Fatal(err)
	}
	result := []int{}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || fields[1] != strconv.Itoa(parent) {
			continue
		}
		pid, err := strconv.Atoi(fields[0])
		if err != nil {
			t.Fatal(err)
		}
		result = append(result, pid)
	}
	return result
}

func listenerNoWorkers(t *testing.T) {
	t.Helper()
	listenerWait(t, func() bool {
		out, err := exec.Command("/bin/ps", "-ax", "-o", "uid=,pid=").Output()
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(out), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 2 && fields[0] == "32765" {
				return false
			}
		}
		return true
	}, "dedicated worker cleanup")
}

func listenerReset(t *testing.T) {
	t.Helper()
	listenerNoWorkers(t)
	for _, path := range []string{listenerSocketDir, listenerStateDir, listenerBinDir} {
		if err := os.RemoveAll(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if os.Chown(listenerSocketDir, 0, 65534) != nil || os.Chmod(listenerSocketDir, 0710) != nil || os.Chmod(listenerBinDir, 0755) != nil {
		t.Fatal("fixture permissions")
	}
	if err := os.WriteFile(listenerState, nil, 0600); err != nil {
		t.Fatal(err)
	}
	listenerInstall(t, listenerFixtureDir+"/read.original")
	out, err := exec.Command("/usr/bin/install", "-m", "555", "/home/arxwall-supervision/worker.original", "/home/arxwall-startup/jail/worker").CombinedOutput()
	if err != nil {
		t.Fatalf("restore fixture worker %v %s", err, out)
	}
}

func listenerInstall(t *testing.T, source string) {
	t.Helper()
	out, err := exec.Command("/usr/bin/install", "-m", "555", source, listenerImage).CombinedOutput()
	if err != nil {
		t.Fatalf("fixture image %v %s", err, out)
	}
}

func listenerBadELF(t *testing.T, mode string) {
	t.Helper()
	data, err := os.ReadFile(listenerImage)
	if err != nil || len(data) < 64 {
		t.Fatal("read static PIE fixture", err)
	}
	if mode == "type" {
		binary.LittleEndian.PutUint16(data[16:], 2)
	} else {
		offset := binary.LittleEndian.Uint64(data[32:])
		count := binary.LittleEndian.Uint16(data[56:])
		found := false
		for i := uint16(0); i < count; i++ {
			ph := offset + uint64(i)*56
			if ph+56 > uint64(len(data)) {
				t.Fatal("fixture header bounds")
			}
			if binary.LittleEndian.Uint32(data[ph:]) != 2 {
				continue
			}
			found = true
			switch mode {
			case "interpreter":
				binary.LittleEndian.PutUint32(data[ph:], 3)
			case "dependency":
				start := binary.LittleEndian.Uint64(data[ph+8:])
				if start+16 > uint64(len(data)) {
					t.Fatal("fixture dynamic bounds")
				}
				binary.LittleEndian.PutUint64(data[start:], 1)
			case "dynamic-bounds":
				binary.LittleEndian.PutUint64(data[ph+32:], ^uint64(0))
			default:
				t.Fatal("unknown fixture mutation")
			}
			break
		}
		if !found {
			t.Fatal("missing static PIE metadata")
		}
	}
	if os.Chmod(listenerImage, 0600) != nil || os.WriteFile(listenerImage, data, 0600) != nil || os.Chmod(listenerImage, 0555) != nil {
		t.Fatal("write static PIE refusal fixture")
	}
}

func listenerExit(t *testing.T, command *exec.Cmd, code int) {
	t.Helper()
	err := command.Wait()
	actual := 0
	if err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatal(err)
		}
		actual = exit.ExitCode()
	}
	if actual != code {
		t.Fatalf("listener exit %d, expected %d", actual, code)
	}
}

func listenerStart(t *testing.T) *exec.Cmd {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	command := exec.CommandContext(ctx, listenerFixtureDir+"/listener")
	command.Env = []string{"PATH=/nonexistent", "LANG=invalid", "EXTRA=refused-in-child"}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = command.Process.Kill(); cancel() })
	listenerWait(t, func() bool {
		info, err := os.Lstat(listenerSocket)
		if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0660 {
			return false
		}
		status, err := exec.Command("/bin/ps", "-p", strconv.Itoa(command.Process.Pid), "-o", "stat=").Output()
		return err == nil && strings.Contains(string(status), "p")
	}, "bound socket")
	return command
}

func listenerRefuse(t *testing.T, args ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, listenerFixtureDir+"/listener", args...)
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	listenerExit(t, command, 70)
}

func TestNativeRuleListenerNamespace(t *testing.T) {
	if !*listenerFixture {
		t.Skip("prepared disposable listener fixture")
	}
	if os.Geteuid() != 0 {
		t.Fatal("root fixture controller required")
	}
	cases := []struct {
		name   string
		mutate func()
	}{
		{"socket-directory-missing", func() { _ = os.RemoveAll(listenerSocketDir) }},
		{"socket-directory-write", func() { _ = os.Chmod(listenerSocketDir, 0770) }},
		{"socket-directory-uid", func() { _ = os.Chown(listenerSocketDir, 1, 65534) }},
		{"socket-directory-gid", func() { _ = os.Chown(listenerSocketDir, 0, 0) }},
		{"socket-directory-symlink", func() { _ = os.RemoveAll(listenerSocketDir); _ = os.Symlink(listenerFixtureDir, listenerSocketDir) }},
		{"existing-file", func() { _ = os.WriteFile(listenerSocket, []byte("owned fixture"), 0600) }},
		{"existing-symlink", func() { _ = os.Symlink(listenerFixtureDir+"/sentinel", listenerSocket) }},
		{"existing-socket", func() {
			l, err := net.ListenUnix("unix", &net.UnixAddr{Name: listenerSocket, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			l.SetUnlinkOnClose(false)
			_ = l.Close()
		}},
		{"state-directory-missing", func() { _ = os.RemoveAll(listenerStateDir) }},
		{"state-directory-mode", func() { _ = os.Chmod(listenerStateDir, 0755) }},
		{"state-directory-gid", func() { _ = os.Chown(listenerStateDir, 0, 65534) }},
		{"state-directory-symlink", func() { _ = os.RemoveAll(listenerStateDir); _ = os.Symlink(listenerFixtureDir, listenerStateDir) }},
		{"state-missing", func() { _ = os.Remove(listenerState) }},
		{"state-mode", func() { _ = os.Chmod(listenerState, 0644) }},
		{"state-uid", func() { _ = os.Chown(listenerState, 1, 0) }},
		{"state-gid", func() { _ = os.Chown(listenerState, 0, 65534) }},
		{"state-hardlink", func() { _ = os.Link(listenerState, listenerStateDir+"/alias") }},
		{"state-symlink", func() { _ = os.Remove(listenerState); _ = os.Symlink(listenerFixtureDir+"/sentinel", listenerState) }},
		{"state-fifo", func() { _ = os.Remove(listenerState); _ = syscall.Mkfifo(listenerState, 0600) }},
		{"state-busy", func() { _ = os.WriteFile(listenerState, []byte("!"), 0600) }},
		{"state-corrupt", func() { _ = os.WriteFile(listenerState, []byte("unknown"), 0600) }},
		{"image-missing", func() { _ = os.Remove(listenerImage) }},
		{"image-write", func() { _ = os.Chmod(listenerImage, 0755) }},
		{"image-uid", func() { _ = os.Chown(listenerImage, 1, 0) }},
		{"image-hardlink", func() { _ = os.Link(listenerImage, listenerBinDir+"/alias") }},
		{"image-symlink", func() {
			_ = os.Remove(listenerImage)
			_ = os.Symlink(listenerFixtureDir+"/read.original", listenerImage)
		}},
		{"image-shape", func() {
			_ = os.Chmod(listenerImage, 0644)
			_ = os.WriteFile(listenerImage, []byte("invalid ELF"), 0555)
			_ = os.Chmod(listenerImage, 0555)
		}},
		{"image-non-pie", func() { listenerBadELF(t, "type") }},
		{"image-interpreter", func() { listenerBadELF(t, "interpreter") }},
		{"image-library-dependency", func() { listenerBadELF(t, "dependency") }},
		{"image-dynamic-bounds", func() { listenerBadELF(t, "dynamic-bounds") }},
		{"image-ancestor-write", func() { _ = os.Chmod(listenerBinDir, 0775) }},
	}
	for _, item := range cases {
		listenerReset(t)
		item.mutate()
		before, _ := os.Lstat(listenerSocket)
		listenerRefuse(t)
		after, _ := os.Lstat(listenerSocket)
		if (before == nil) != (after == nil) || (before != nil && !os.SameFile(before, after)) {
			t.Fatal("refusal replaced namespace", item.name)
		}
	}
	listenerReset(t)
	listenerRefuse(t, "--reset")
	broker := listenerStart(t)
	listenerRefuse(t) // Lifetime flock ownership and existing socket both refuse.
	if err := broker.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	listenerExit(t, broker, 0)
	if listenerMark(t) != "" {
		t.Fatal("idle stop marked state")
	}
	listenerRefuse(t) // Stale socket persists; no automatic replacement.
	t.Log("RULE-LISTENER-01 unsafe namespace/state/static image and stale socket refused without replacement")
	t.Log("RULE-LISTENER-02 exclusive listener ownership and graceful idle stop passed")
}

func TestNativeRuleListenerReads(t *testing.T) {
	if !*listenerFixture {
		t.Skip("prepared disposable listener fixture")
	}
	listenerReset(t)
	broker := listenerStart(t)
	info, err := os.Lstat(listenerSocket)
	if err != nil {
		t.Fatal(err)
	}
	st := info.Sys().(*syscall.Stat_t)
	if info.Mode().Perm() != 0660 || st.Uid != 0 || st.Gid != 65534 {
		t.Fatal("created socket authority")
	}
	// Inspect parent independently; the only numeric FDs are null stdio, state and socket.
	out, err := exec.Command("/usr/bin/fstat", "-p", strconv.Itoa(broker.Process.Pid)).Output()
	if err != nil {
		t.Fatal("parent descriptor inventory", err)
	}
	lines := strings.Split(string(out), "\n")
	if len(lines) < 2 {
		t.Fatal("missing descriptor inventory")
	}
	header := strings.Fields(lines[0])
	column := -1
	for i, value := range header {
		if value == "FD" {
			column = i
		}
	}
	if column < 0 {
		t.Fatal("unknown descriptor inventory profile")
	}
	descriptors := map[int]bool{}
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) <= column {
			continue
		}
		if strings.Contains(line, "/dev/pf") {
			t.Fatal("PF capability in persistent parent")
		}
		token := fields[column]
		if token == "text" || token == "wd" || token == "root" {
			continue
		}
		// OpenBSD fstat appends '*' immediately after a socket FD number.
		fd, err := strconv.Atoi(strings.TrimSuffix(token, "*"))
		if err != nil || fd < 0 || fd > 4 || descriptors[fd] {
			t.Fatalf("unexpected parent descriptor token %q", token)
		}
		if fd == 4 {
			if token != "4*" || len(fields) <= column+2 || fields[column+1] != "unix" || fields[column+2] != "stream" {
				t.Fatal("unexpected listener socket descriptor profile")
			}
		} else if token != strconv.Itoa(fd) {
			t.Fatal("socket capability outside fixed listener slot")
		}
		descriptors[fd] = true
	}
	if len(descriptors) != 5 {
		t.Fatal("outside descriptor in parent")
	}
	for i := 0; i < 5; i++ {
		if !descriptors[i] {
			t.Fatal("missing fixed parent descriptor")
		}
	}
	status, err := exec.Command("/bin/ps", "-p", strconv.Itoa(broker.Process.Pid), "-o", "stat=").Output()
	if err != nil || !strings.Contains(string(status), "p") {
		t.Fatal("persistent parent not pledged", err)
	}
	// Intentionally relax this test socket to get wrong credentials past mode checks.
	if os.Chmod(listenerSocketDir, 0711) != nil || os.Chmod(listenerSocket, 0666) != nil {
		t.Fatal("peer fixture mode")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	for _, item := range []struct{ uid, gid uint32 }{{32764, 32764}, {65534, 32764}} {
		command := transportChildCommand(ctx, "raw:exact", listenerSocket, item.uid)
		command.SysProcAttr.Credential.Gid = item.gid
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("wrong peer refusal %v %s", err, output)
		}
		if listenerMark(t) != "" || len(listenerChildren(t, broker.Process.Pid)) != 0 {
			t.Fatal("wrong caller dispatched")
		}
	}
	cancel()
	if os.Chmod(listenerSocketDir, 0710) != nil || os.Chmod(listenerSocket, 0660) != nil {
		t.Fatal("restore socket mode")
	}
	before := oracle(t)
	ctx, cancel = context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	type result struct {
		data []byte
		err  error
	}
	completed := make(chan result, 2)
	for i := 0; i < 2; i++ {
		command := listenerCaller(ctx, "series")
		go func() { data, err := command.CombinedOutput(); completed <- result{data, err} }()
	}
	finished := 0
	observedBusy := false
	for finished < 2 {
		select {
		case result := <-completed:
			if result.err != nil {
				t.Fatalf("actual listener series %v %s", result.err, result.data)
			}
			var facts []openbsd.PFRules
			if json.Unmarshal(result.data, &facts) != nil || len(facts) != 4 {
				t.Fatal("wrong serial result set")
			}
			for _, actual := range facts {
				checkOracle(t, before, actual, oracle(t))
			}
			finished++
		default:
			if len(listenerChildren(t, broker.Process.Pid)) > 1 {
				t.Fatal("concurrent privileged dispatch")
			}
			if listenerMark(t) == "!" {
				observedBusy = true
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	if !observedBusy {
		t.Fatal("in-flight state never observed")
	}
	listenerWait(t, func() bool { return listenerMark(t) == "" && len(listenerChildren(t, broker.Process.Pid)) == 0 }, "ready after successful reap")
	if err := broker.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	listenerExit(t, broker, 0)
	listenerNoWorkers(t)
	t.Log("RULE-LISTENER-03 pledged parent retained no PF/outside handles and wrong peers never dispatched")
	t.Log("RULE-LISTENER-04 overlapping actual reads serialized, independent counters matched and cleanup completed")
}

func TestNativeRuleListenerInterlock(t *testing.T) {
	if !*listenerFixture {
		t.Skip("prepared disposable listener fixture")
	}
	// Every failed authorized child causes a marked fail-stop, including safe pre-PF refusal.
	for _, mode := range []string{"raw:version", "raw:rights", "raw:stall", "failed-child", "failed-worker", "timeout-child"} {
		listenerReset(t)
		if mode == "failed-child" {
			listenerInstall(t, listenerFixtureDir+"/child-2")
		}
		if mode == "failed-worker" {
			out, err := exec.Command("/usr/bin/install", "-m", "555", "/home/arxwall-supervision/fixture-4", "/home/arxwall-startup/jail/worker").CombinedOutput()
			if err != nil {
				t.Fatalf("failure worker %v %s", err, out)
			}
		}
		if mode == "timeout-child" {
			listenerInstall(t, listenerFixtureDir+"/child-1")
		}
		broker := listenerStart(t)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		var command *exec.Cmd
		if strings.HasPrefix(mode, "raw:") {
			command = transportChildCommand(ctx, mode, listenerSocket, 65534)
		} else {
			command = listenerCaller(ctx, "raw-hang")
		}
		started := time.Now()
		output, err := command.CombinedOutput()
		cancel()
		if err != nil {
			t.Fatalf("failure caller %s %v %s", mode, err, output)
		}
		listenerExit(t, broker, 70)
		if listenerMark(t) != "!" {
			t.Fatal("failed dispatch cleared interlock", mode)
		}
		if mode == "timeout-child" && (time.Since(started) < 11*time.Second || time.Since(started) > 17*time.Second) {
			t.Fatal("unexpected dispatch timeout bound")
		}
		listenerNoWorkers(t)
		if err := os.Remove(listenerSocket); err != nil {
			t.Fatal(err)
		}
		listenerRefuse(t) // Even after the process/lock/socket disappears.
	}
	// Successful delayed synthetic fixture proves fresh exec and graceful active stop.
	listenerReset(t)
	listenerInstall(t, listenerFixtureDir+"/child-3")
	broker := listenerStart(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	command := listenerCaller(ctx, "empty")
	var output bytes.Buffer
	command.Stdout = &output
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	listenerWait(t, func() bool { return listenerMark(t) == "!" && len(listenerChildren(t, broker.Process.Pid)) == 1 }, "active graceful dispatch")
	if err := broker.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := command.Wait(); err != nil {
		t.Fatal("active completion", err)
	}
	cancel()
	listenerExit(t, broker, 0)
	if listenerMark(t) != "" {
		t.Fatal("successful active stop retained mark")
	}
	// Kill the parent with a known held child. Record/reconcile that child explicitly.
	listenerReset(t)
	listenerInstall(t, listenerFixtureDir+"/child-1")
	broker = listenerStart(t)
	ctx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
	command = listenerCaller(ctx, "raw-hang")
	var diagnostic bytes.Buffer
	command.Stdout = &diagnostic
	command.Stderr = &diagnostic
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	var children []int
	listenerWait(t, func() bool {
		children = listenerChildren(t, broker.Process.Pid)
		return listenerMark(t) == "!" && len(children) == 1
	}, "held dispatch before parent kill")
	if err := broker.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = broker.Wait()
	if listenerMark(t) != "!" {
		t.Fatal("parent death cleared mark")
	}
	if err := os.Remove(listenerSocket); err != nil {
		t.Fatal(err)
	}
	listenerRefuse(t)
	if err := syscall.Kill(children[0], 0); err != nil {
		t.Fatal("held child unexpectedly absent before reconciliation", err)
	}
	// No signal is sent after the observed child has been reaped/disappeared.
	if err := syscall.Kill(children[0], syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	if err := command.Wait(); err != nil {
		t.Fatalf("reconciled caller %v %s", err, diagnostic.Bytes())
	}
	cancel()
	listenerWait(t, func() bool { return errors.Is(syscall.Kill(children[0], 0), syscall.ESRCH) }, "fixture orphan reaping")
	listenerNoWorkers(t)
	listenerReset(t) // Explicit test-only reconciliation after all known survivors are gone.
	broker = listenerStart(t)
	_ = broker.Process.Signal(syscall.SIGTERM)
	listenerExit(t, broker, 0)
	t.Log("RULE-LISTENER-05 failed/stalled dispatches and parent timeout retained interlock and refused restart")
	t.Log("RULE-LISTENER-06 active graceful stop and fresh static exec profile passed")
	t.Log("RULE-LISTENER-07 parent death retained interlock with live child; explicit fixture reconciliation preceded restart")
}

func TestNativeFixedRuleNamespace(t *testing.T) {
	if !*listenerFixture {
		t.Skip("prepared disposable namespace fixture")
	}
	if os.Getuid() != 0 {
		t.Fatal("requires disposable root controller")
	}
	for _, mode := range []string{"valid", "directory-mode", "directory-group", "directory-owner", "socket-mode", "socket-group", "socket-owner", "socket-symlink", "directory-symlink", "regular", "absent"} {
		t.Run(mode, func(t *testing.T) {
			listenerReset(t)
			l, err := net.ListenUnix("unix", &net.UnixAddr{Name: listenerSocket, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			l.SetUnlinkOnClose(false)
			defer l.Close()
			if os.Chown(listenerSocket, 0, 65534) != nil || os.Chmod(listenerSocket, 0660) != nil {
				t.Fatal("socket fixture")
			}
			switch mode {
			case "directory-mode":
				_ = os.Chmod(listenerSocketDir, 0770)
			case "directory-group":
				_ = os.Chown(listenerSocketDir, 0, 0)
			case "directory-owner":
				_ = os.Chown(listenerSocketDir, 65534, 65534)
			case "socket-mode":
				_ = os.Chmod(listenerSocket, 0666)
			case "socket-group":
				_ = os.Chown(listenerSocket, 0, 0)
			case "socket-owner":
				_ = os.Chown(listenerSocket, 65534, 65534)
			case "socket-symlink":
				_ = os.Remove(listenerSocket)
				_ = os.Symlink(listenerFixtureDir+"/sentinel", listenerSocket)
			case "directory-symlink":
				_ = os.Remove(listenerSocket)
				_ = os.Remove(listenerSocketDir)
				_ = os.Symlink(listenerFixtureDir, listenerSocketDir)
			case "regular":
				_ = os.Remove(listenerSocket)
				_ = os.WriteFile(listenerSocket, []byte("fixture"), 0660)
				_ = os.Chown(listenerSocket, 0, 65534)
			case "absent":
				_ = os.Remove(listenerSocket)
			}
			err = inspectListener(listenerSocket)
			if mode == "valid" && err != nil {
				t.Fatal("safe namespace refused", err)
			}
			if mode == "absent" && !errors.Is(err, ErrTransport) {
				t.Fatal("absence status")
			}
			if mode != "valid" && mode != "absent" && !errors.Is(err, ErrPeer) {
				t.Fatal("unsafe namespace admitted", err)
			}
		})
	}
	listenerReset(t)
	broker := listenerStart(t)
	_ = broker.Process.Signal(syscall.SIGTERM)
	listenerExit(t, broker, 0)
	t.Log("RULE-VIEW-01 fixed profile and namespace refusal boundary passed")
}
