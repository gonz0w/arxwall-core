//go:build openbsd && cgo

// SPDX-License-Identifier: BSD-3-Clause

package pfruleworker

import (
	"runtime"
	"syscall"
)

func transportSupported() bool {
	release, err := syscall.Sysctl("kern.osrelease")
	return err == nil && release == "7.9" && runtime.GOARCH == "amd64"
}
