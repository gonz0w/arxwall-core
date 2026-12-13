// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd && cgo

package inventory

import (
	"context"
	"syscall"
	"testing"
	"time"
)

// BenchmarkNativeInventoryCPU is an opt-in diagnostic for the isolated guest.
// Fixed-count batches amortize coarse CPU accounting. Back-to-back commands
// measure work, not the five-minute idle budget of the running services.
func BenchmarkNativeInventoryCPU(b *testing.B) {
	if nativeProfile() != Ready {
		b.Fatal("requires an unprivileged OpenBSD amd64 guest")
	}
	ctx := context.Background()
	usage := func(who int) syscall.Rusage {
		var r syscall.Rusage
		if err := syscall.Getrusage(who, &r); err != nil {
			b.Fatal(err)
		}
		return r
	}
	batch := func(name string, run func() bool) {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			before, children := usage(syscall.RUSAGE_SELF), usage(syscall.RUSAGE_CHILDREN)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if !run() {
					b.Fatal("incomplete inventory read")
				}
			}
			b.StopTimer()
			after, reaped := usage(syscall.RUSAGE_SELF), usage(syscall.RUSAGE_CHILDREN)
			perOp := func(ns int64) float64 { return float64(ns) / float64(time.Microsecond) / float64(b.N) }
			b.ReportMetric(perOp(after.Utime.Nano()-before.Utime.Nano()), "user-us/op")
			b.ReportMetric(perOp(after.Stime.Nano()-before.Stime.Nano()), "system-us/op")
			b.ReportMetric(perOp(reaped.Utime.Nano()-children.Utime.Nano()+reaped.Stime.Nano()-children.Stime.Nano()), "child-us/op")
		})
	}
	complete := func(s Snapshot) bool {
		return s.OS.Status == Ready && s.Interfaces.Status == Ready && s.Counters.Status == Ready &&
			s.IPv4Routes.Status == Ready && s.IPv6Routes.Status == Ready && s.Services.Status == Ready
	}
	batch("collect", func() bool { return complete(Collect(ctx)) })
	batch("os", func() bool { return readIdentity(ctx, nativeQuery).Status == Ready })
	for _, read := range []struct {
		name string
		op   command
	}{
		{"interfaces", interfacesRead}, {"counters", countersRead},
		{"ipv4", ipv4Read}, {"ipv6", ipv6Read}, {"services", servicesRead},
	} {
		batch(read.name, func() bool {
			return execute(ctx, read.op, 3*time.Second, maxOutput).status == Ready
		})
	}
	// Replay one complete set in memory. No native output leaves the process.
	var captured []execution
	record := func(ctx context.Context, op command, timeout time.Duration, limit int) execution {
		r := execute(ctx, op, timeout, limit)
		captured = append(captured, r)
		return r
	}
	values := make(map[string]string)
	if !complete(collect(ctx, record, Ready, func(key string) (string, error) {
		value, err := nativeQuery(key)
		values[key] = value
		return value, err
	})) {
		b.Fatal("cannot capture replay input")
	}
	batch("replay", func() bool {
		remaining := captured
		replay := func(context.Context, command, time.Duration, int) execution {
			r := remaining[0]
			remaining = remaining[1:]
			return r
		}
		return complete(collect(ctx, replay, Ready, func(key string) (string, error) { return values[key], nil })) && len(remaining) == 0
	})
}
