//go:build !openbsd || !cgo

// SPDX-License-Identifier: BSD-3-Clause
package ntpdstatus

func supported() bool     { return false }
func callerAllowed() bool { return false }
