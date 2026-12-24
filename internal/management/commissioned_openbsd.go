//go:build openbsd && amd64 && cgo && arxwall_commissioned

// SPDX-License-Identifier: BSD-3-Clause
package management

import (
	"context"
	"os"
	"syscall"

	"github.com/gonz0w/arxwall-core/internal/observation"
)

// ListenCommissioned is the fixed foreground entry for a commissioned appliance.
// A live authenticated read must succeed before advertising either API.
func ListenCommissioned(ctx context.Context, cache *observation.Cache) (*Server, string, error) {
	return listenCommissioned(ctx, cache, false)
}

// ListenChanges explicitly enables the separate guardian review credential.
func ListenChanges(ctx context.Context, cache *observation.Cache) (*Server, string, error) {
	return listenCommissioned(ctx, cache, true)
}
func listenCommissioned(ctx context.Context, cache *observation.Cache, changes bool) (*Server, string, error) {
	if ctx == nil || ctx.Err() != nil || cache == nil {
		return nil, "", ErrPlanning
	}
	reader, err := newAuthorityReader()
	if err != nil {
		return nil, "", ErrPlanning
	}
	inputs, err := readPlanningInputs(reader.gid, true, changes)
	if err != nil {
		return nil, "", ErrPlanning
	}
	planner := &Planner{profile: inputs.profile, reader: reader}
	if _, err := planner.readAuthority(ctx); err != nil || ctx.Err() != nil {
		return nil, "", ErrPlanning
	}
	s, addr, e := listenAdmitted("127.0.0.1:8181", cache, inputs.observation, planner)
	if changes && e == nil {
		s.http.Handler.(*handler).changes = &changeRelay{credential: inputs.change, principal: inputs.profile.principal, exchange: planner.exchange}
	}
	return s, addr, e
}

// LockPlanningStartup serializes foreground startup, supervisor restarts
// and offline rotation. A supervised worker inherits the same open file
// description. Check the named inode after locking, even for inherited FDs.
func LockPlanningStartup(inherited *os.File) (*os.File, error) {
	reader, err := newAuthorityReader()
	if err != nil || !planningAncestors() {
		return nil, ErrPlanning
	}
	dir, err := os.Lstat(planningDirectory)
	if err != nil || !planningMetadata(dir, reader.gid, true) {
		return nil, ErrPlanning
	}
	const path = planningDirectory + "/" + planningFile
	f := inherited
	if f == nil {
		f, err = os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return nil, ErrPlanning
		}
	}
	held, err := f.Stat()
	if err == nil && planningMetadata(held, reader.gid, false) && syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil {
		// The root rotator creates its barrier before probing this lock.
		// After a swap an old file descriptor must never admit a new read.
		_, barrier := os.Lstat(planningDirectory + "/.rotation")
		named, e := os.Lstat(path)
		if os.IsNotExist(barrier) && e == nil && samePlanningSnapshot(held, named) {
			return f, nil
		}
	}
	f.Close()
	return nil, ErrPlanning
}
