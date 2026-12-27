// SPDX-License-Identifier: BSD-3-Clause
package ntpdstatus

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/gonz0w/arxwall-core/internal/platform/openbsd"
)

const clientDeadline = time.Second
const socketPath = "/var/run/arxwall-ntpd-status/read.sock"

// Client has no target, operation, timeout or recovery options. Its zero value
// is usable. Unsupported builds never inspect or connect to a native endpoint.
type Client struct{}

func NewClient() (*Client, error) {
	if supported() && !callerAllowed() {
		return nil, ErrPeer
	}
	return &Client{}, nil
}

// A context timer can deliver cancellation after the absolute deadline.
func budgetError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if end, ok := ctx.Deadline(); ok && !time.Now().Before(end) {
		return context.DeadlineExceeded
	}
	return nil
}

func (c *Client) Read(ctx context.Context) (synchronized bool, result error) {
	if c == nil || ctx == nil {
		return false, ErrClient
	}
	ctx, cancel := context.WithTimeout(ctx, clientDeadline)
	defer cancel()
	if err := budgetError(ctx); err != nil {
		return false, err
	}
	if !supported() {
		return false, openbsd.ErrUnavailable
	}
	if err := budgetError(ctx); err != nil {
		return false, err
	}
	if !callerAllowed() {
		return false, ErrPeer
	}
	if err := budgetError(ctx); err != nil {
		return false, err
	}
	if err := inspect(socketPath); err != nil {
		return false, err
	}
	if err := budgetError(ctx); err != nil {
		return false, err
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", socketPath)
	if err != nil {
		return false, transportError(ctx, err)
	}
	defer func() {
		if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			synchronized = false
			result = errors.Join(result, ErrTransport)
		}
	}()
	unix, ok := conn.(*net.UnixConn)
	if !ok {
		return false, ErrTransport
	}
	// Recheck protected metadata after connect. Kernel peer credentials bind the
	// actual connection; neither check attests the answering executable or IDs
	// after its privileged bind. The reader's permanent drop needs native proof.
	if err := budgetError(ctx); err != nil {
		return false, err
	}
	if err := inspect(socketPath); err != nil {
		return false, err
	}
	return readConnected(ctx, unix, openbsd.PeerIdentity)
}

func readConnected(ctx context.Context, conn *net.UnixConn, peer func(*net.UnixConn) (openbsd.Identity, error)) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, clientDeadline)
	defer cancel()
	if err := budgetError(ctx); err != nil {
		return false, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		return false, ErrTransport
	}
	identity, err := peer(conn)
	if err != nil || identity != (openbsd.Identity{}) {
		return false, ErrPeer
	}
	if err := budgetError(ctx); err != nil {
		return false, err
	}
	n, _, err := conn.WriteMsgUnix(request[:], nil, nil)
	if err != nil || n != len(request) {
		return false, transportError(ctx, err)
	}
	if err = conn.CloseWrite(); err != nil {
		return false, transportError(ctx, err)
	}
	var frame [9]byte
	used := 0
	// Bound ancillary storage independently of the eight-byte data frame.
	control := make([]byte, 4096)
	for {
		n, ancillary, flags, _, err := conn.ReadMsgUnix(frame[used:], control)
		// Rights remain untrusted native handles. Close every actually installed FD,
		// including truncated ancillary reception, before returning no facts.
		if ancillary > 0 {
			closeRights(control[:ancillary])
			return false, ErrFrame
		}
		if flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 || errors.Is(err, syscall.EMSGSIZE) {
			return false, ErrFrame
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return false, transportError(ctx, err)
		}
		used += n
		if used > 8 {
			return false, ErrLimit
		}
		if errors.Is(err, io.EOF) || n == 0 {
			break
		}
	}
	if err := budgetError(ctx); err != nil {
		return false, err
	}
	if used == 0 {
		return false, ErrTransport
	}
	value, err := decode(frame[:used])
	if err != nil {
		return false, err
	}
	if err := budgetError(ctx); err != nil {
		return false, err
	}
	return value, nil
}

func transportError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
		return ErrPeer
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		return context.DeadlineExceeded
	}
	return ErrTransport
}
func namespaceError(err error) error {
	if errors.Is(err, os.ErrPermission) {
		return ErrPeer
	}
	return ErrTransport
}
func inspect(path string) error {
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
			if stat.Gid != observerGroup || info.Mode().Perm() != 0710 {
				return ErrPeer
			}
		} else if info.Mode().Perm()&0022 != 0 {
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
		info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || stat.Uid != 0 || stat.Gid != observerGroup || stat.Nlink != 1 {
		return ErrPeer
	}
	return nil
}
