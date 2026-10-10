//go:build !openbsd || !cgo

// SPDX-License-Identifier: BSD-3-Clause

package openbsd

import (
	"errors"
	"testing"
)

func TestPFRulesUnavailable(t *testing.T) {
	reader := &PFReader{fd: 42, opened: true}
	if _, err := reader.ReadRulesBeforePledge(); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	if reader.fd != 42 {
		t.Fatal("unsupported read poisoned an unopened native capability")
	}
}
