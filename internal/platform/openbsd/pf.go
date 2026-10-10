// SPDX-License-Identifier: BSD-3-Clause

package openbsd

import "sync"

// PFStatus contains only the aggregate facts selected for this helper increment.
// An error must never be rendered as a disabled firewall or zero states.
type PFStatus struct {
	Enabled    bool   `json:"enabled"`
	StateCount uint64 `json:"state_count"`
}

// PFReader owns a close-on-exec, read-only descriptor from the fixed /dev/pf
// path or the fixed validated one-shot startup handoff. No caller can choose
// a descriptor, ioctl number, flags or raw structure.
type PFReader struct {
	mu     sync.Mutex
	fd     int
	opened bool
}

func OpenPF() (*PFReader, error) { return openPF() }

func (reader *PFReader) ReadStatus() (PFStatus, error) {
	if reader == nil {
		return PFStatus{}, ErrInvalidInput
	}
	reader.mu.Lock()
	defer reader.mu.Unlock()
	if !reader.opened {
		return PFStatus{}, ErrInvalidInput
	}
	return readPFStatus(reader.fd)
}

func (reader *PFReader) Close() error {
	if reader == nil {
		return ErrInvalidInput
	}
	reader.mu.Lock()
	defer reader.mu.Unlock()
	if !reader.opened {
		return ErrInvalidInput
	}
	err := closePF(reader.fd)
	reader.fd = -1
	return err
}

// DropPrivileges permanently replaces real/effective/saved IDs and removes all
// supplementary groups. This is a startup primitive for a dedicated process;
// failure after any partial transition requires immediate process termination.
func DropPrivileges(uid, gid uint32) error {
	if uid == 0 || gid == 0 || uid > 1<<31-1 || gid > 1<<31-1 {
		return ErrInvalidInput
	}
	return dropPrivileges(uid, gid)
}
