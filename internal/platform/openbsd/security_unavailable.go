//go:build !openbsd || !cgo

// SPDX-License-Identifier: BSD-3-Clause

package openbsd

import "net"

func peerIdentity(*net.UnixConn) (Identity, error) { return Identity{}, ErrUnavailable }
func pledge(string, *string) error                 { return ErrUnavailable }
func unveil(string, string) error                  { return ErrUnavailable }
func lockUnveil() error                            { return ErrUnavailable }
