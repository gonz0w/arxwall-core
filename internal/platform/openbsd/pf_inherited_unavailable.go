//go:build !openbsd || !cgo

// SPDX-License-Identifier: BSD-3-Clause

package openbsd

func takeInheritedPF() (*PFReader, error) { return nil, ErrUnavailable }
