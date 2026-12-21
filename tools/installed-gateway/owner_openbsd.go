//go:build amd64 && gatewayfixture

// SPDX-License-Identifier: BSD-3-Clause

// Explicitly provisioned, disconnected four-port exercise only. No PF
// operations, arbitrary commands, imported PIDs or service configuration.
package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"
)

const (
	files    = "/etc/arxwall/gateway-lab/"
	lockFile = "/var/run/arxwall-gateway-lab.lock"
	leases   = "/var/db/arxwall-gateway-lab/leases"
)

func record() []byte {
	f, e := os.Open("/etc/arxwall/policy-state/current.record")
	if e != nil {
		return nil
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, 161))
	if e != nil {
		return nil
	}
	return b
}

func verify(ctx context.Context, mode string) bool {
	check, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	return exec.CommandContext(check, "/bin/ksh", files+"check-services.sh", mode).Run() == nil
}

func unchanged(s selection) bool {
	now, ok := settled(record())
	return ok && s == now
}

// Keep the reviewed listeners stable until the original guardian arms
// the watchdog. Never extend this bound or start anything while pending.
func awaitArm(ctx context.Context, s selection) {
	pending := record()
	if !s.preparing(pending) {
		return
	}
	wait, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	for {
		out, err := exec.CommandContext(wait, "/sbin/sysctl", "-n", "kern.watchdog.period").Output()
		if err != nil || string(out) != "0\n" {
			return
		}
		select {
		case <-wait.Done():
			return
		case <-time.After(150 * time.Millisecond):
			if !bytes.Equal(pending, record()) {
				return
			}
		}
	}
}

// Reap only our own foreground children. Never start a replacement until
// every old child is gone. Keep the lease database across selections.
func serve(ctx context.Context, s selection) {
	var children []*exec.Cmd
	done := make(chan struct{}, 3)
	remaining := 0
	defer func() {
		for _, c := range children {
			_ = c.Process.Signal(syscall.SIGTERM)
		}
		for range remaining {
			<-done
		}
		fmt.Println("services stopped")
	}()
	for _, args := range [][]string{
		{"/usr/sbin/unbound", "-d", "-c", files + "unbound.conf"},
		{"/usr/sbin/dhcpd", "-d", "-c", files + "dhcpd.conf", "-l", leases, "em2", "em3"},
		{"/usr/sbin/rad", "-d", "-f", files + "rad.conf"},
	} {
		if ctx.Err() != nil || !unchanged(s) {
			return
		}
		c := exec.Command(args[0], args[1:]...)
		if c.Start() != nil {
			return
		}
		children = append(children, c)
		remaining++
		go func() { _ = c.Wait(); done <- struct{}{} }()
	}
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	checked := make(chan bool, 1)
	checkCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { checked <- verify(checkCtx, "--recheck-lab") }()
	for {
		select {
		case <-ctx.Done():
			return
		case <-done:
			remaining--
			return
		case ok := <-checked:
			if !ok || !unchanged(s) {
				return
			}
			fmt.Println("services matched confirmed policy")
		case <-tick.C:
			if !unchanged(s) {
				awaitArm(ctx, s)
				return
			}
		}
	}
}

func main() {
	if len(os.Args) != 2 || os.Args[1] != "--isolated-em2-em3" || os.Geteuid() != 0 {
		os.Exit(78)
	}
	syscall.Umask(0077)
	lock, err := os.OpenFile(lockFile, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil || syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		os.Exit(78)
	}
	defer lock.Close()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	var attempted selection
	retry := time.Time{}
	for ctx.Err() == nil {
		s, ok := settled(record())
		if ok && (attempted != s || time.Now().After(retry)) {
			attempted = s
			if verify(ctx, "--verify-lab") && unchanged(s) {
				serve(ctx, s)
			}
			retry = time.Now().Add(15 * time.Second)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}
