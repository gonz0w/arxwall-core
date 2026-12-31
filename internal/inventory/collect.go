// SPDX-License-Identifier: BSD-3-Clause
package inventory

import (
	"context"
	"errors"
	"os"
	"time"
)

var interfacesRead = command{"/sbin/ifconfig", []string{"-Aa"}}
var countersRead = command{"/usr/bin/netstat", []string{"-inb"}}
var ipv4Read = command{"/usr/bin/netstat", []string{"-rn", "-T", "0", "-f", "inet"}}
var ipv6Read = command{"/usr/bin/netstat", []string{"-rn", "-T", "0", "-f", "inet6"}}

var servicesRead = command{"/bin/ps", []string{"-A", "-o", "state=,ucomm="}}

type runner func(context.Context, command, time.Duration, int) execution

// Collect performs a fixed identity check and five sequential commands with a shared fifteen-second
// context. Call from the collection scheduler, never an HTTP handler.
// OpenBSD 7.9 or 8.0 AMD64 and a non-root process are required. No files or host network
// settings are changed. This component does not install a confinement policy.
func Collect(ctx context.Context) Snapshot {
	return collect(ctx, execute, nativeProfile(), nativeQuery)
}
func readSection[T any](ctx context.Context, run runner, op command, parse func([]byte) (T, error)) Section[T] {
	s := Section[T]{Started: time.Now().UTC()}
	r := run(ctx, op, 3*time.Second, maxOutput)
	s.Status = r.status
	if r.status == Ready {
		facts, err := parse(r.stdout)
		switch {
		case errors.Is(err, errLimit):
			s.Status = LimitExceeded
		case err != nil:
			s.Status = Malformed
		default:
			s.Facts = &facts
		}
	}
	s.Completed = time.Now().UTC()
	return s
}
func collect(parent context.Context, run runner, profile Status, query func(string) (string, error)) Snapshot {
	s := Snapshot{}
	if profile != Ready {
		now := time.Now().UTC()
		s.OS = Section[OS]{Status: profile, Started: now, Completed: now}
		s.Interfaces = Section[[]Interface]{Status: profile, Started: now, Completed: now}
		s.Counters = Section[[]Counter]{Status: profile, Started: now, Completed: now}
		s.IPv4Routes = Section[[]Route]{Status: profile, Started: now, Completed: now}
		s.IPv6Routes = Section[[]Route]{Status: profile, Started: now, Completed: now}
		s.Services = Section[[]Service]{Status: profile, Started: now, Completed: now}
		return s
	}
	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	defer cancel()
	s.OS = readIdentity(ctx, query)
	if s.OS.Status != Ready {
		// Do not interpret networking output against an unidentified release.
		now := time.Now().UTC()
		status := NotCollected
		if s.OS.Status == Unsupported {
			status = Unsupported
		}
		if ctx.Err() != nil {
			status = contextStatus(ctx)
		} else if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
			// The shared budget can expire before cancellation is delivered.
			// An identity-only timeout still leaves later reads not collected.
			status = Timeout
		}
		s.Interfaces = Section[[]Interface]{Status: status, Started: now, Completed: now}
		s.Counters = Section[[]Counter]{Status: status, Started: now, Completed: now}
		s.IPv4Routes = Section[[]Route]{Status: status, Started: now, Completed: now}
		s.IPv6Routes = Section[[]Route]{Status: status, Started: now, Completed: now}
		s.Services = Section[[]Service]{Status: status, Started: now, Completed: now}
		return s
	}
	s.Interfaces = readSection(ctx, run, interfacesRead, parseInterfaces)
	s.Counters = readSection(ctx, run, countersRead, parseCounters)
	s.IPv4Routes = readSection(ctx, run, ipv4Read, func(b []byte) ([]Route, error) { return parseRoutes(b, 4) })
	s.IPv6Routes = readSection(ctx, run, ipv6Read, func(b []byte) ([]Route, error) { return parseRoutes(b, 6) })
	s.Services = readSection(ctx, run, servicesRead, parseServices)
	return s
}

// Read the same three immutable kernel strings on every collection. Keep
// the release gate ahead of any utility launch, even after a successful read.
func readIdentity(parent context.Context, query func(string) (string, error)) Section[OS] {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	start := time.Now()
	finish := func(status Status, facts *OS) Section[OS] {
		end := time.Now()
		if ctx.Err() != nil {
			status, facts = contextStatus(ctx), nil
		} else if !end.Before(deadline) {
			status, facts = Timeout, nil
		}
		return Section[OS]{Status: status, Facts: facts, Started: start.UTC(), Completed: end.UTC()}
	}
	var identity OS
	for _, field := range [...]struct {
		key   string
		value *string
	}{
		{"kern.ostype", &identity.Name},
		{"kern.osrelease", &identity.Release},
		{"hw.machine", &identity.Architecture},
	} {
		if ctx.Err() != nil || !time.Now().Before(deadline) {
			return finish(Timeout, nil)
		}
		value, err := query(field.key)
		switch {
		case errors.Is(err, os.ErrPermission):
			return finish(PermissionDenied, nil)
		case err != nil:
			return finish(NativeError, nil)
		case len(value) > maxLine:
			return finish(LimitExceeded, nil)
		case value == "":
			return finish(Malformed, nil)
		}
		*field.value = value
	}
	if identity != (OS{"OpenBSD", "7.9", "amd64"}) && identity != (OS{"OpenBSD", "8.0", "amd64"}) {
		return finish(Unsupported, nil)
	}
	return finish(Ready, &identity)
}
