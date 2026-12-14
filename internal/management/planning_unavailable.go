//go:build !openbsd || !amd64 || !cgo

// SPDX-License-Identifier: BSD-3-Clause
package management

import "context"

// No native constructor exists on unsupported targets.
func (*Planner) readAuthority(context.Context) (planningDocument, error) {
	return planningDocument{}, ErrPlanning
}
