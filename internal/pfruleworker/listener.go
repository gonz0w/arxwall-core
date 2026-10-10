// SPDX-License-Identifier: BSD-3-Clause
package pfruleworker

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"syscall"

	"github.com/gonz0w/arxwall-core/internal/platform/openbsd"
)

// ListenerClient has no configurable authority, operation or recovery action.
// Its zero value is valid; every read rechecks profile, identity and namespace.
type ListenerClient struct{}

func NewListenerClient() (*ListenerClient, error) {
	if err := listenerProfile(); err != nil {
		return nil, err
	}
	return &ListenerClient{}, nil
}

func listenerProfile() error {
	if !transportSupported() {
		return openbsd.ErrUnavailable
	}
	if os.Getuid() != 65534 || os.Geteuid() != 65534 || os.Getgid() != 65534 || os.Getegid() != 65534 {
		return ErrClient
	}
	return nil
}

// Read dials only the compile-time fixed namespace, then hands ownership to the
// caller/EOF-verified connected reader. It never retries or manages the listener.
func (c *ListenerClient) Read(ctx context.Context) (openbsd.PFRules, error) {
	if c == nil || ctx == nil {
		return openbsd.PFRules{}, ErrClient
	}
	if err := listenerProfile(); err != nil {
		return openbsd.PFRules{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, TransportDeadline)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return openbsd.PFRules{}, err
	}
	if err := inspectListener(listenerPath); err != nil {
		return openbsd.PFRules{}, err
	}
	connection, err := (&net.Dialer{}).DialContext(ctx, "unix", listenerPath)
	if err != nil {
		if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
			return openbsd.PFRules{}, ErrPeer
		}
		return openbsd.PFRules{}, transportError(ctx, err)
	}
	conn, ok := connection.(*net.UnixConn)
	if !ok {
		_ = connection.Close()
		return openbsd.PFRules{}, ErrTransport
	}
	return ReadConnected(ctx, conn)
}

// Protected root ancestors prevent an unprivileged namespace replacement. Peer
// verification still decides the authority of the actual connected endpoint.
func inspectListener(path string) error {
	parent := filepath.Dir(path)
	for current := parent; ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil {
			return namespaceError(err)
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.IsDir() || stat.Uid != 0 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
			return ErrPeer
		}
		if current == parent {
			if stat.Gid != 65534 || info.Mode().Perm() != 0710 {
				return ErrPeer
			}
		} else if stat.Gid != 0 || info.Mode().Perm()&0022 != 0 {
			return ErrPeer
		}
		if current == "/" {
			break
		}
	}
	info, err := os.Lstat(path)
	if err != nil {
		return namespaceError(err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0660 ||
		info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || stat.Uid != 0 || stat.Gid != 65534 {
		return ErrPeer
	}
	return nil
}
func namespaceError(err error) error {
	if errors.Is(err, os.ErrPermission) {
		return ErrPeer
	}
	return ErrTransport
}
