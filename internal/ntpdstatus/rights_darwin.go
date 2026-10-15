//go:build darwin

// SPDX-License-Identifier: BSD-3-Clause
package ntpdstatus

import (
	"syscall"
	"unsafe"
)

// Darwin can retain the original cmsg length when truncating SCM_RIGHTS.
// Its four-byte ancillary alignment has no padding between native int FDs.
// These are recvmsg kernel control bytes, never application payload bytes.
// This host-test compatibility path is not compiled into the OpenBSD product.
func closeRights(control []byte) {
	headerSize := syscall.CmsgLen(0)
	for len(control) >= headerSize {
		header := *(*syscall.Cmsghdr)(unsafe.Pointer(&control[0]))
		length := uint64(header.Len)
		if length < uint64(headerSize) {
			return
		}
		available := length
		if available > uint64(len(control)) {
			available = uint64(len(control))
		}
		data := control[headerSize:int(available)]
		if header.Level == syscall.SOL_SOCKET && header.Type == syscall.SCM_RIGHTS {
			message := syscall.SocketControlMessage{Header: header, Data: data[:len(data)/4*4]}
			rights, _ := syscall.ParseUnixRights(&message)
			for _, fd := range rights {
				_ = syscall.Close(fd)
			}
		}
		if length > uint64(len(control)) {
			return
		}
		step := syscall.CmsgSpace(int(length) - headerSize)
		if step <= 0 || step > len(control) {
			return
		}
		control = control[step:]
	}
}
