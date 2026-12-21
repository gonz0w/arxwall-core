// SPDX-License-Identifier: BSD-3-Clause
package management

import (
	"context"
	"github.com/gonz0w/arxwall-core/internal/gateway"
	"github.com/gonz0w/arxwall-core/internal/policy"
)

func selectedGateway(ctx context.Context, raw []byte, principal [32]byte, exchange func(context.Context, []byte, int) ([]byte, error)) (gateway.Bundle, error) {
	c, e := policy.ParseCandidate(raw)
	if e != nil {
		return gateway.Bundle{}, ErrPlanning
	}
	b, e := c.GatewayServices()
	if e != nil {
		return gateway.Bundle{}, ErrPlanning
	}
	req := authorityRequest()
	reply, e := exchange(ctx, req[:], 256)
	if e != nil || ctx.Err() != nil {
		return gateway.Bundle{}, ErrPlanning
	}
	doc, e := authorityDocument(principal, reply)
	if e != nil || reply[9] != 0 || doc.Authority.ConfirmedRevision != c.Revision() {
		return gateway.Bundle{}, ErrPlanning
	}
	return b, nil
}
