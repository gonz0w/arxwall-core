//go:build !openbsd || !cgo

// SPDX-License-Identifier: BSD-3-Clause

package openbsd

func readPFRules(int) (PFRules, error, bool) { return PFRules{}, ErrUnavailable, false }
