// SPDX-License-Identifier: BSD-3-Clause

// Package ntpdstatus reads one fixed synchronization predicate. Native control
// descriptors and native frames never cross this boundary into Core.
package ntpdstatus

import "errors"

var (
	ErrClient    = errors.New("ntpd status client refused")
	ErrPeer      = errors.New("ntpd status authority refused")
	ErrTransport = errors.New("ntpd status reader unavailable")
	ErrFrame     = errors.New("ntpd status response malformed")
	ErrLimit     = errors.New("ntpd status response limit exceeded")
	ErrBusy      = errors.New("ntpd status reader busy")
)

var request = [8]byte{'A', 'X', 'N', 'T', 1, 1, 0, 0}

func decode(frame []byte) (bool, error) {
	if len(frame) > 8 {
		return false, ErrLimit
	}
	if len(frame) != 8 || string(frame[:4]) != "AXNS" || frame[4] != 1 || frame[6] != 0 || frame[7] != 0 {
		return false, ErrFrame
	}
	switch frame[5] {
	case 0:
		return false, nil
	case 1:
		return true, nil
	case 2:
		return false, ErrBusy
	default:
		return false, ErrFrame
	}
}
