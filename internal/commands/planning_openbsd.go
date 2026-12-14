//go:build openbsd && amd64 && cgo && arxwall_commissioned

// SPDX-License-Identifier: BSD-3-Clause
package commands

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/gonz0w/arxwall-core/internal/management"
	"github.com/gonz0w/arxwall-core/internal/observation"
)

func servePlanning(ctx context.Context, out, diagnostic io.Writer) int {
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		fmt.Fprintln(diagnostic, management.ErrIdentity)
		return 1
	}
	cache, err := observation.New()
	if err != nil {
		fmt.Fprintln(diagnostic, "observation startup failed")
		return 1
	}
	server, addr, err := management.ListenCommissioned(ctx, cache)
	if err != nil {
		fmt.Fprintln(diagnostic, err)
		return 1
	}
	if err := runForeground(ctx, cache, server, out, "Planning API listening on "+addr); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(diagnostic, err)
		return 1
	}
	return 0
}
