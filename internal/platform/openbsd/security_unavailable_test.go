//go:build !openbsd || !cgo

// SPDX-License-Identifier: BSD-3-Clause

package openbsd

import (
	"errors"
	"net"
	"testing"
)

func TestUnavailableFailsClosed(t *testing.T) {
	if reader, err := OpenPF(); reader != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unsupported PF binding: %v", err)
	}
	if err := DropPrivileges(12345, 12345); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	for _, err := range []error{Pledge("stdio", nil), Unveil("/etc/hosts", "r"), LockUnveil()} {
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("unsupported binding returned %v", err)
		}
	}
	if identity, err := PeerIdentity(new(net.UnixConn)); identity != (Identity{}) || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unsupported credentials: %v, %v", identity, err)
	}
}
