//go:build openbsd

// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import "syscall"

// Go requests close-on-exec ancillary handling, and OpenBSD recvit adds
// MSG_DONTWAIT for Go's nonblocking descriptor. Both survive in msg_flags.
const pfPeerReceiveFlags = syscall.MSG_CMSG_CLOEXEC | syscall.MSG_DONTWAIT
