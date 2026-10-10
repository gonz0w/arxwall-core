//go:build !openbsd || !cgo

// SPDX-License-Identifier: BSD-3-Clause

package pfruleworker

func transportSupported() bool { return false }
