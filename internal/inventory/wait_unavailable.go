// SPDX-License-Identifier: BSD-3-Clause
//go:build !cgo || (!openbsd && !darwin && !linux)

package inventory

import "errors"

const waitAvailable = false

func childExited(int) (bool, error) { return false, errors.New("native child observation unavailable") }
