// SPDX-License-Identifier: BSD-3-Clause

package openbsd

import (
	"errors"
	"strings"
	"testing"
)

func TestRejectInvalidInputBeforeNativeCall(t *testing.T) {
	bad := "stdio\x00inet"
	for _, check := range []func() error{
		func() error { return Pledge(bad, nil) },
		func() error { return Pledge("stdio", &bad) },
		func() error { return Pledge(strings.Repeat("x", 4096), nil) },
		func() error { return Unveil("/etc/hosts\x00/etc", "r") },
		func() error { return Unveil("relative", "r") },
		func() error { return Unveil("/etc/hosts", "rr") },
		func() error { return Unveil("/etc/hosts", "z") },
		func() error { _, err := PeerIdentity(nil); return err },
	} {
		if err := check(); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("invalid input returned %v", err)
		}
	}
}
