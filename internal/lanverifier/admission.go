//go:build !arxwall_runtime_sealed || !openbsd || !amd64

// SPDX-License-Identifier: BSD-3-Clause
package lanverifier

func nativeAdmission() bool { return false }
