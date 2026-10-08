//go:build !openbsd || !cgo

// SPDX-License-Identifier: BSD-3-Clause

package pfhelper

import (
	"context"
	"github.com/gonz0w/arxwall-core/internal/platform/openbsd"
)

func run(context.Context, Config) error { return openbsd.ErrUnavailable }
