// SPDX-License-Identifier: BSD-3-Clause
package inventory

import (
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestCollectionKeepsIndependentFailuresAndTimestamps(t *testing.T) {
	for _, release := range []string{"7.9", "8.0"} {
		t.Run(release, func(t *testing.T) { testPartialCollection(t, release) })
	}
}
func testPartialCollection(t *testing.T, release string) {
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
	var keys []string
	s := collect(context.Background(), run, Ready, func(key string) (string, error) {
		keys = append(keys, key)
		return map[string]string{"kern.ostype": "OpenBSD", "kern.osrelease": release, "hw.machine": "amd64"}[key], nil
	})
	if !reflect.DeepEqual(keys, []string{"kern.ostype", "kern.osrelease", "hw.machine"}) {
		t.Fatal("unexpected identity queries", keys)
	}
	if s.OS.Status != Ready || s.OS.Facts == nil || s.OS.Facts.Release != release || s.Interfaces.Status != Timeout || s.Interfaces.Facts != nil || s.Counters.Status != Ready || s.IPv4Routes.Status != Malformed || s.IPv4Routes.Facts != nil || s.IPv6Routes.Status != Ready || s.Services.Status != Ready {
		t.Fatalf("partial status/facts lost: %+v", s)
	}
	if len(calls) != 5 || !reflect.DeepEqual(calls, []command{interfacesRead, countersRead, ipv4Read, ipv6Read, servicesRead}) {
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
		}, profile, nil)
		if s.OS.Status != profile || s.Interfaces.Status != profile || s.Counters.Status != profile || s.IPv4Routes.Status != profile || s.IPv6Routes.Status != profile || s.Services.Status != profile || s.OS.Facts != nil {
			t.Fatal("profile failure semantics", s)
		}
	}
}
func TestIdentityFailureStopsCommands(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		err         error
		want        Status
	}{
		{"unsupported", "7.8", nil, Unsupported},
		{"future", "8.1", nil, Unsupported},
		{"suffix", "8.0-current", nil, Unsupported},
		{"empty", "", nil, Malformed},
		{"oversized", strings.Repeat("x", maxLine+1), nil, LimitExceeded},
		{"denied", "7.9", os.ErrPermission, PermissionDenied},
		{"failure", "7.9", errors.New("synthetic"), NativeError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := collect(context.Background(), nil, Ready, func(key string) (string, error) {
				switch key {
				case "kern.ostype":
					return "OpenBSD", nil
				case "kern.osrelease":
					return tc.value, tc.err
				case "hw.machine":
					return "amd64", nil
				}
				t.Fatal("unexpected key")
				return "", nil
			})
			want := NotCollected
			if tc.want == Unsupported {
				want = Unsupported
			}
			if s.OS.Status != tc.want || s.OS.Facts != nil || s.Interfaces.Status != want || s.Counters.Status != want || s.IPv4Routes.Status != want || s.IPv6Routes.Status != want || s.Services.Status != want {
				t.Fatal("invalid identity published facts or guessed capabilities", s)
			}
		})
	}
}
func TestIdentityCancellationStopsQueries(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	n := 0
	s := collect(ctx, nil, Ready, func(key string) (string, error) { n++; cancel(); return "OpenBSD", nil })
	if n != 1 || s.OS.Status != Canceled || s.OS.Facts != nil || s.Interfaces.Status != Canceled {
		t.Fatal("cancellation lost", s)
	}
	ctx, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer stop()
	if s := collect(ctx, nil, Ready, nil); s.OS.Status != Timeout || s.OS.Facts != nil || s.Interfaces.Status != Timeout {
		t.Fatal("late identity query", s)
	}
}

func TestIdentityParentDeadlineBeforeTimerDelivery(t *testing.T) {
	ctx := elapsedParentDeadline{context.Background()}
	s := collect(ctx, nil, Ready, func(string) (string, error) {
		t.Fatal("identity query started after the parent deadline")
		return "", nil
	})
	if s.OS.Status != Timeout || s.Interfaces.Status != Timeout || s.Counters.Status != Timeout ||
		s.IPv4Routes.Status != Timeout || s.IPv6Routes.Status != Timeout || s.Services.Status != Timeout {
		t.Fatal("parent timeout lost before timer delivery", s)
	}
	if s.OS.Facts != nil || s.Interfaces.Facts != nil || s.Counters.Facts != nil ||
		s.IPv4Routes.Facts != nil || s.IPv6Routes.Facts != nil || s.Services.Facts != nil {
		t.Fatal("expired collection returned facts")
	}
}
