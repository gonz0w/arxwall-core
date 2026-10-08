// SPDX-License-Identifier: BSD-3-Clause
//go:build !openbsd

package inventory

func nativeProfile() Status { return Unsupported }
