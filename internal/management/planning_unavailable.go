//go:build !openbsd || !amd64 || !cgo

// SPDX-License-Identifier: BSD-3-Clause
package management

import (
	"context"
	"github.com/gonz0w/arxwall-core/internal/gateway"
)

// No native constructor exists on unsupported targets.
func (*Planner) readAuthority(context.Context) (planningDocument, error) {
	return planningDocument{}, ErrPlanning
}

func SelectedGateway(context.Context, []byte) (gateway.Bundle, error) {
	return gateway.Bundle{}, ErrPlanning
}
