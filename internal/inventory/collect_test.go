// SPDX-License-Identifier: BSD-3-Clause
package inventory

import (
	"context"
	"reflect"
	"testing"
	"time"
)

func TestCollectionKeepsIndependentFailuresAndTimestamps(t *testing.T) {
	var calls []command
	run := func(ctx context.Context, op command, budget time.Duration, cap int) execution {
		calls = append(calls, op)
		if budget != 3*time.Second || cap != maxOutput {
			t.Fatal("unexpected bounds")
		}
		if d, ok := ctx.Deadline(); !ok || time.Until(d) > 15*time.Second {
			t.Fatal("missing shared deadline")
		}
		switch op.path {
		case "/sbin/sysctl":
			return execution{Ready, fixture(t, "os.txt")}
		case "/bin/ps":
			return execution{Ready, []byte("S sshd\n")}
		case "/sbin/ifconfig":
			return execution{Timeout, nil}
		default:
			if reflect.DeepEqual(op.args, countersRead.args) {
				return execution{Ready, fixture(t, "netstat-inb.txt")}
			}
			if reflect.DeepEqual(op.args, ipv4Read.args) {
				return execution{Ready, []byte("bad\n")}
			}
			return execution{Ready, routeFixture(t, 6)}
		}
	}
	s := collect(context.Background(), run, Ready)
	if s.OS.Status != Ready || s.Interfaces.Status != Timeout || s.Interfaces.Facts != nil || s.Counters.Status != Ready || s.IPv4Routes.Status != Malformed || s.IPv4Routes.Facts != nil || s.IPv6Routes.Status != Ready || s.Services.Status != Ready {
		t.Fatalf("partial status/facts lost: %+v", s)
	}
	if len(calls) != 6 || !reflect.DeepEqual(calls, []command{osRead, interfacesRead, countersRead, ipv4Read, ipv6Read, servicesRead}) {
		t.Fatal("fixed commands changed", calls)
	}
	if s.OS.Started.IsZero() || s.OS.Completed.Before(s.OS.Started) || s.Counters.Started.Before(s.OS.Completed) {
		t.Fatal("collection intervals lost")
	}
}
func TestUnsupportedAndRootProfilesNeverExecute(t *testing.T) {
	for _, profile := range []Status{Unsupported, PermissionDenied} {
		s := collect(context.Background(), func(context.Context, command, time.Duration, int) execution {
			t.Fatal("forbidden execution")
			return execution{}
		}, profile)
		if s.OS.Status != profile || s.Interfaces.Status != profile || s.Counters.Status != profile || s.IPv4Routes.Status != profile || s.IPv6Routes.Status != profile || s.Services.Status != profile || s.OS.Facts != nil {
			t.Fatal("profile failure semantics", s)
		}
	}
}
func TestUnidentifiedReleaseStopsNetworkReads(t *testing.T) {
	calls := 0
	s := collect(context.Background(), func(context.Context, command, time.Duration, int) execution {
		calls++
		return execution{Ready, []byte("kern.ostype=OpenBSD\nkern.osrelease=7.8\nhw.machine=amd64\n")}
	}, Ready)
	if calls != 1 || s.OS.Status != Unsupported || s.Interfaces.Status != Unsupported || s.Services.Status != Unsupported || s.Counters.Facts != nil {
		t.Fatal("unsupported profile guessed", s)
	}
}

func TestOSFailureDoesNotInventCapabilityAbsence(t *testing.T) {
	calls := 0
	s := collect(context.Background(), func(context.Context, command, time.Duration, int) execution { calls++; return execution{Timeout, nil} }, Ready)
	if calls != 1 || s.OS.Status != Timeout || s.Interfaces.Status != NotCollected || s.Counters.Status != NotCollected || s.IPv4Routes.Status != NotCollected || s.IPv6Routes.Status != NotCollected || s.Services.Status != NotCollected {
		t.Fatal("unobserved networking called unsupported", s)
	}
}
