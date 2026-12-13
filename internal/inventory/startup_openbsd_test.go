// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd && cgo

package inventory

import (
	"context"
	"encoding/json"
	"fmt"
	"syscall"
	"testing"
	"time"
)

// Totals, not per-call estimates. Guest CPU accounting has coarse resolution.
type startupTotals struct {
	Count                        int
	StartWallNS, TotalWallNS     int64
	StartUserNS, StartSystemNS   int64
	ParentUserNS, ParentSystemNS int64
	ChildUserNS, ChildSystemNS   int64
}

func (s *startupTotals) measure(b *testing.B, op command, control bool) {
	usage := func(who int) syscall.Rusage {
		var r syscall.Rusage
		if err := syscall.Getrusage(who, &r); err != nil {
			b.Fatal(err)
		}
		return r
	}
	var sample launchSample
	children, parent := usage(syscall.RUSAGE_CHILDREN), usage(syscall.RUSAGE_SELF)
	begin := time.Now()
	r, facts := executeOwned(context.Background(), op, 3*time.Second, maxOutput, &sample, nil)
	elapsed := time.Since(begin)
	end, reaped := usage(syscall.RUSAGE_SELF), usage(syscall.RUSAGE_CHILDREN)
	if sample.beforeErr != nil || sample.afterErr != nil || r.status != Ready ||
		!facts.signaled || !facts.reaped || facts.waitErr != nil || (len(r.stdout) == 0) != control {
		b.Fatal("incomplete owned command measurement")
	}
	s.Count++
	s.StartWallNS += sample.elapsed.Nanoseconds()
	s.TotalWallNS += elapsed.Nanoseconds()
	s.StartUserNS += sample.after.Utime.Nano() - sample.before.Utime.Nano()
	s.StartSystemNS += sample.after.Stime.Nano() - sample.before.Stime.Nano()
	s.ParentUserNS += end.Utime.Nano() - parent.Utime.Nano()
	s.ParentSystemNS += end.Stime.Nano() - parent.Stime.Nano()
	s.ChildUserNS += reaped.Utime.Nano() - children.Utime.Nano()
	s.ChildSystemNS += reaped.Stime.Nano() - children.Stime.Nano()
}

// BenchmarkNativeStartup pairs a no-output native executable with each
// utility. Both use the real bounded executor. Alternate which goes first
// and rotate the first utility so short host-load changes affect both arms.
func BenchmarkNativeStartup(b *testing.B) {
	if nativeProfile() != Ready || (b.N != 1 && b.N != 20) {
		b.Fatal("requires the unprivileged OpenBSD fixture and -benchtime=20x")
	}
	noop := command{path: "/home/arxwall-inventory/noop"}
	reads := [...]struct {
		name string
		op   command
	}{
		{"interfaces", interfacesRead}, {"counters", countersRead},
		{"ipv4", ipv4Read}, {"ipv6", ipv6Read}, {"services", servicesRead},
	}
	type pair struct{ Control, Utility startupTotals }
	var pairs [len(reads)]pair
	for round := 0; round < b.N; round++ {
		for j := range reads {
			i := (round + j) % len(reads)
			p := &pairs[i]
			if (round+i)%2 == 0 {
				p.Control.measure(b, noop, true)
			}
			p.Utility.measure(b, reads[i].op, false)
			if (round+i)%2 != 0 {
				p.Control.measure(b, noop, true)
			}
		}
	}
	if b.N == 1 {
		return
	} // calibration warms both arms
	b.StopTimer()
	rows := make(map[string]pair)
	for i, read := range reads {
		rows[read.name] = pairs[i]
	}
	data, err := json.Marshal(rows)
	if err != nil {
		b.Fatal(err)
	}
	fmt.Printf("\nARX_STARTUP %s\n", data)
}
