// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd

package inventory

import (
	"os"
	"runtime"
	"syscall"
)

func nativeProfile() Status {
	if runtime.GOARCH != "amd64" || !waitAvailable {
		return Unsupported
	}
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		return PermissionDenied
	}
	return Ready
}

func nativeQuery(key string) (string, error) { return syscall.Sysctl(key) }
