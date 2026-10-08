// SPDX-License-Identifier: BSD-3-Clause

package openbsd

import (
	"errors"
	"testing"
)

func TestPFZeroValueCannotUseStdin(t *testing.T) {
	reader := new(PFReader)
	if _, err := reader.ReadStatus(); !errors.Is(err, ErrInvalidInput) {
		t.Fatal(err)
	}
	if err := reader.Close(); !errors.Is(err, ErrInvalidInput) {
		t.Fatal(err)
	}
	if err := DropPrivileges(0, 12345); !errors.Is(err, ErrInvalidInput) {
		t.Fatal(err)
	}
}
