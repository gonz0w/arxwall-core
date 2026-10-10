// SPDX-License-Identifier: BSD-3-Clause

package openbsd

import "sync"

var inheritedPF struct {
	sync.Mutex
	taken bool
}

// TakeInheritedPFBeforePledge consumes fixed startup descriptor 3 exactly once.
// It requires permanent unprivileged IDs/no supplementary groups and validates
// a read-only character descriptor with a fixed PF status ioctl. No caller may
// select an FD/path/ioctl. Failure closes descriptor 3 and requires process exit.
// Invoke only in a fixed one-shot child before pledge, never in Core or HTTP.
func TakeInheritedPFBeforePledge() (*PFReader, error) {
	inheritedPF.Lock()
	defer inheritedPF.Unlock()
	if inheritedPF.taken {
		return nil, ErrInvalidInput
	}
	inheritedPF.taken = true
	return takeInheritedPF()
}
