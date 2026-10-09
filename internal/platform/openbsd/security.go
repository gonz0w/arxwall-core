// SPDX-License-Identifier: BSD-3-Clause

// Package openbsd provides narrow bindings to OpenBSD base libc. It does not
// choose a privilege policy or authorize a helper operation.
package openbsd

import (
	"errors"
	"net"
	"strings"
)

var (
	ErrUnavailable  = errors.New("OpenBSD libc security binding unavailable")
	ErrInvalidInput = errors.New("invalid security binding input")
)

// Identity is the effective UID and GID recorded by the kernel. Accepted Unix
// connections identify the connecting caller; connected clients identify the
// peer listener's bind-time identity. It is not a supplementary group list or PID.
type Identity struct {
	UID uint32
	GID uint32
}

// PeerIdentity reads credentials from a connected Unix connection while its
// descriptor is held by net's RawConn. Never trust credentials in a message.
func PeerIdentity(conn *net.UnixConn) (Identity, error) {
	if conn == nil {
		return Identity{}, ErrInvalidInput
	}
	return peerIdentity(conn)
}

// Pledge irreversibly restricts the whole process. Call only in the dedicated
// process being confined, after initialization. A nil execPromises preserves
// the kernel's current exec policy; a pointer to an empty string restricts a
// later exec to exit only. A successful call does not qualify a Go code path.
func Pledge(promises string, execPromises *string) error {
	if !validCString(promises) || (execPromises != nil && !validCString(*execPromises)) {
		return ErrInvalidInput
	}
	return pledge(promises, execPromises)
}

// Unveil adds or narrows visibility of a fixed absolute path. Call LockUnveil
// after installing all paths. Existing descriptors remain accessible.
func Unveil(path, permissions string) error {
	if !validCString(path) || !strings.HasPrefix(path, "/") || len(permissions) > 4 {
		return ErrInvalidInput
	}
	seen := make(map[rune]bool)
	for _, permission := range permissions {
		if !strings.ContainsRune("rwxc", permission) || seen[permission] {
			return ErrInvalidInput
		}
		seen[permission] = true
	}
	return unveil(path, permissions)
}

// LockUnveil prevents all future changes to the process's filesystem view.
func LockUnveil() error { return lockUnveil() }

func validCString(value string) bool {
	return len(value) < 4096 && !strings.ContainsRune(value, 0)
}
