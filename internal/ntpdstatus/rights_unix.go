//go:build !darwin

// SPDX-License-Identifier: BSD-3-Clause
package ntpdstatus

import "syscall"

// OpenBSD's kernel supplies native ancillary records; do not guess another OS's
// header or padding ABI. Also close any complete records preceding an error.
func closeRights(control []byte) {
	messages, _ := syscall.ParseSocketControlMessage(control)
	for _, message := range messages {
		if message.Header.Level == syscall.SOL_SOCKET && message.Header.Type == syscall.SCM_RIGHTS {
			rights, _ := syscall.ParseUnixRights(&message)
			for _, fd := range rights {
				_ = syscall.Close(fd)
			}
		}
	}
}
