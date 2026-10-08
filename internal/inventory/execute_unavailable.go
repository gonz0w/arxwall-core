// SPDX-License-Identifier: BSD-3-Clause
//go:build !openbsd && !darwin && !linux

package inventory

import (
	"context"
	"time"
)

type command struct {
	path string
	args []string
}
type execution struct {
	status Status
	stdout []byte
}

func execute(context.Context, command, time.Duration, int) execution {
	return execution{status: Unsupported}
}

func contextStatus(ctx context.Context) Status {
	if ctx.Err() == context.DeadlineExceeded {
		return Timeout
	}
	return Canceled
}
