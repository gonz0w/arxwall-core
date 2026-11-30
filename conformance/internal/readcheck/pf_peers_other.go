//go:build !openbsd

// SPDX-License-Identifier: BSD-3-Clause
package readcheck

// Portable tests do not qualify OpenBSD receive behavior.
const pfPeerReceiveFlags = 0
