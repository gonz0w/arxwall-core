//go:build arxwall_runtime_sealed && openbsd && amd64

// SPDX-License-Identifier: BSD-3-Clause
package lanverifier

import "syscall"

// The native guardian has already checked the fixed principal, descriptor
// provenance and package hashes. This leaf has no pathname or listener input.
func nativeAdmission() bool {
	uid, gid := syscall.Getuid(), syscall.Getgid()
	if uid == 0 || gid == 0 || syscall.Geteuid() != uid || syscall.Getegid() != gid {
		return false
	}
	for fd := 3; fd <= 6; fd++ {
		var st syscall.Stat_t
		if syscall.Fstat(fd, &st) != nil {
			return false
		}
		if fd < 5 {
			if st.Mode&syscall.S_IFMT != syscall.S_IFSOCK {
				return false
			}
		} else if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Uid != 0 || st.Gid != 0 {
			return false
		}
	}
	return true
}
