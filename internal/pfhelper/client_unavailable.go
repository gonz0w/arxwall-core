//go:build !openbsd || !cgo

// SPDX-License-Identifier: BSD-3-Clause
package pfhelper

func clientSupported() bool { return false }
