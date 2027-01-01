// SPDX-License-Identifier: BSD-3-Clause

package pfruleworker

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"syscall"
	"time"

	"github.com/gonz0w/arxwall-core/internal/platform/openbsd"
)

const Request = `{"version":1,"operation":"pf-rules"}`
const TransportDeadline = 10 * time.Second

var (
	ErrClient    = errors.New("PF rule connected client refused")
	ErrPeer      = errors.New("PF rule transport authority refused")
	ErrTransport = errors.New("PF rule connected transport unavailable")
)

func ruleTransportProfile(release, arch string) bool {
	return arch == "amd64" && (release == "7.9" || release == "8.0")
}

// ReadConnected consumes and closes one already-connected Unix stream. It
// verifies root peer authority before sending the fixed request. Dial/listener
// namespace ownership and serialized dispatch belong to the fixed listener.
// It never starts a native process, retries or accepts an operation selector.
func ReadConnected(ctx context.Context, conn *net.UnixConn) (facts openbsd.PFRules, result error) {
	if conn == nil {
		return openbsd.PFRules{}, ErrClient
	}
	defer func() {
		if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			facts = openbsd.PFRules{}
			result = errors.Join(result, ErrTransport)
		}
	}()
	if ctx == nil {
		return openbsd.PFRules{}, ErrClient
	}
	if !transportSupported() {
		return openbsd.PFRules{}, openbsd.ErrUnavailable
	}
	if os.Getuid() != 65534 || os.Geteuid() != 65534 || os.Getgid() != 65534 || os.Getegid() != 65534 {
		return openbsd.PFRules{}, ErrClient
	}
	return readConnected(ctx, conn, openbsd.PeerIdentity)
}

func readConnected(ctx context.Context, conn *net.UnixConn, identity func(*net.UnixConn) (openbsd.Identity, error)) (openbsd.PFRules, error) {
	ctx, cancel := context.WithTimeout(ctx, TransportDeadline)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return openbsd.PFRules{}, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	expires, _ := ctx.Deadline()
	if err := conn.SetDeadline(expires); err != nil {
		return openbsd.PFRules{}, ErrTransport
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return openbsd.PFRules{}, ErrTransport
	}
	var kind int
	var nativeErr error
	if err = raw.Control(func(fd uintptr) {
		kind, nativeErr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_TYPE)
	}); err != nil || nativeErr != nil || kind != syscall.SOCK_STREAM {
		return openbsd.PFRules{}, ErrPeer
	}
	peer, err := identity(conn)
	if err != nil || peer.UID != 0 || peer.GID != 0 {
		return openbsd.PFRules{}, ErrPeer
	}
	n, _, err := conn.WriteMsgUnix([]byte(Request), nil, nil)
	if err != nil || n != len(Request) {
		return openbsd.PFRules{}, transportError(ctx, err)
	}
	if err := conn.CloseWrite(); err != nil {
		return openbsd.PFRules{}, transportError(ctx, err)
	}
	frame := make([]byte, 0, 32*1024)
	buffer := make([]byte, 32*1024)
	control := make([]byte, syscall.CmsgLen(0))
	for {
		n, ancillary, flags, _, err := conn.ReadMsgUnix(buffer, control)
		if ancillary != 0 || flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 || errors.Is(err, syscall.EMSGSIZE) {
			return openbsd.PFRules{}, ErrFrame
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return openbsd.PFRules{}, transportError(ctx, err)
		}
		if n > MaxFrameBytes-len(frame) {
			return openbsd.PFRules{}, ErrWorkerLimit
		}
		frame = append(frame, buffer[:n]...)
		if errors.Is(err, io.EOF) || n == 0 {
			break
		}
	}
	if err := ctx.Err(); err != nil {
		return openbsd.PFRules{}, err
	}
	if len(frame) == 0 {
		return openbsd.PFRules{}, ErrTransport
	}
	facts, err := Decode(frame)
	if err != nil {
		return openbsd.PFRules{}, err
	}
	if err := ctx.Err(); err != nil {
		return openbsd.PFRules{}, err
	}
	return facts, nil
}

func transportError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		return context.DeadlineExceeded
	}
	return ErrTransport
}
