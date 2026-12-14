//go:build openbsd && amd64 && cgo && arxwall_commissioned

// SPDX-License-Identifier: BSD-3-Clause
package management

import (
	"context"

	"github.com/gonz0w/arxwall-core/internal/observation"
)

// ListenCommissioned is the fixed foreground entry for a commissioned appliance.
// A live authenticated read must succeed before advertising either API.
func ListenCommissioned(ctx context.Context, cache *observation.Cache) (*Server, string, error) {
	if ctx == nil || ctx.Err() != nil || cache == nil {
		return nil, "", ErrPlanning
	}
	reader, err := newAuthorityReader()
	if err != nil {
		return nil, "", ErrPlanning
	}
	inputs, err := readPlanningInputs(reader.gid, true)
	if err != nil {
		return nil, "", ErrPlanning
	}
	planner := &Planner{profile: inputs.profile, reader: reader}
	if _, err := planner.readAuthority(ctx); err != nil || ctx.Err() != nil {
		return nil, "", ErrPlanning
	}
	return listenAdmitted("127.0.0.1:8181", cache, inputs.observation, planner)
}
