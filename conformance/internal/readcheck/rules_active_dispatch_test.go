// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

const activeInventory = "10 1 0 0 0 0 listener\n20 10 32765 32765 32765 32765 worker\n21 20 32765 32765 32765 32765 worker\n30 1 65534 65534 65534 65534 core\n"

func TestRuleActiveLineageRequiresExactOwnedLiveAndReparentedChain(t *testing.T) {
	want := ruleActiveActors{20, 21}
	if got, ok := ruleActiveLineage([]byte(activeInventory), 10, false); !ok || got != want {
		t.Fatal("live chain refused")
	}
	orphan := strings.Replace(strings.TrimPrefix(activeInventory, "10 1 0 0 0 0 listener\n"), "20 10 ", "20 1 ", 1)
	if got, ok := ruleActiveLineage([]byte(orphan), 10, true); !ok || got != want {
		t.Fatal("reparented chain refused")
	}
	for _, bad := range []string{
		strings.Replace(activeInventory, "21 20 ", "21 1 ", 1), strings.Replace(activeInventory, "32765", "65534", 1), strings.Replace(activeInventory, "worker", "unknown", 1),
		activeInventory + "22 20 32765 32765 32765 32765 worker\n", activeInventory + "22 10 0 0 0 0 other\n", activeInventory + "21 20 32765 32765 32765 32765 worker\n", strings.Replace(activeInventory, "20 10", "020 10", 1), strings.TrimSuffix(activeInventory, "\n"), "", orphan,
	} {
		if _, ok := ruleActiveLineage([]byte(bad), 10, false); ok {
			t.Fatal("unowned/ambiguous chain accepted")
		}
	}
	if _, ok := ruleActiveLineage([]byte(activeInventory), 10, true); ok {
		t.Fatal("live parent called reparented")
	}
	if _, ok := ruleActiveLineage([]byte(orphan), 0, true); ok {
		t.Fatal("unknown owner accepted")
	}
}

const activePF = "USER CMD PID FD DEV INUM MODE R/W SZ|DV NAME\n32765 worker 20 3 4,0 12 20600 r 73,0 /dev/pf\n32765 worker 21 3 4,0 12 20600 rp 73,0 /dev/pf\n"

func TestRuleActivePFRequiresBothKnownReadonlyNativeVnodes(t *testing.T) {
	actors := ruleActiveActors{20, 21}
	if !ruleActivePF([]byte(activePF), actors) {
		t.Fatal("native read-only filtered rows refused")
	}
	for _, bad := range []string{strings.Replace(activePF, " 20 3 ", " 22 3 ", 1), strings.Replace(activePF, " 21 3 ", " 20 3 ", 1), strings.Replace(activePF, " 21 3 ", " 21 4 ", 1), strings.Replace(activePF, " r ", " rw ", 1), strings.Replace(activePF, " rp ", " rpe ", 1), strings.Replace(activePF, "20600", "100600", 1), strings.Replace(activePF, "4,0 12", "4,0 13", 1), strings.Replace(activePF, "73,0", "74,0", 1), strings.Replace(activePF, "/dev/pf", "/dev/null", 1), activePF + "0 parent 10 3 4,0 12 20600 r 73,0 /dev/pf\n", strings.TrimSuffix(activePF, "\n"), ""} {
		if ruleActivePF([]byte(bad), actors) {
			t.Fatal("foreign/writable/displaced capability accepted")
		}
	}
	if ruleActivePF([]byte(activePF), ruleActiveActors{20, 20}) {
		t.Fatal("aliased roles accepted")
	}
}

func TestRuleActiveKillRequiresOwnedSignalSpecificReap(t *testing.T) {
	c := exec.Command("/bin/sh", "-c", "exec sleep 30")
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if e := c.Start(); e != nil {
		t.Fatal(e)
	}
	listener := &ruleListener{cmd: c, done: make(chan error, 1)}
	go func() { listener.done <- c.Wait() }()
	defer c.Process.Kill()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if !killOwnedRuleListener(ctx, &listener) || listener != nil {
		t.Fatal("owned SIGKILL/reap not qualified")
	}
	if killOwnedRuleListener(ctx, &listener) {
		t.Fatal("absent process accepted")
	}
}
