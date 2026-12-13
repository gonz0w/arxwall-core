// SPDX-License-Identifier: BSD-3-Clause
//go:build !openbsd

package inventory

import "errors"

func nativeProfile() Status { return Unsupported }

func nativeQuery(string) (string, error) { return "", errors.New("unsupported inventory platform") }
