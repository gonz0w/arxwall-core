//go:build !openbsd || !cgo

// SPDX-License-Identifier: BSD-3-Clause

package pfruleworker

import "github.com/gonz0w/arxwall-core/internal/platform/openbsd"

func nativeSupervise() ([]byte, error) { return nil, openbsd.ErrUnavailable }
