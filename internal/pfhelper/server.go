// SPDX-License-Identifier: BSD-3-Clause

package pfhelper

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"syscall"
	"time"

	"github.com/gonz0w/arxwall-core/internal/platform/openbsd"
)

const RequestDeadline = 3 * time.Second

type statusReader interface {
	ReadStatus() (openbsd.PFStatus, error)
}

type server struct {
	callerUID      uint32
	reader         statusReader
	identity       func(*net.UnixConn) (openbsd.Identity, error)
	deadline       time.Duration
	terminate      func(int)
	closeAncillary func([]byte) error
}

func newServer(uid uint32, reader statusReader) *server {
	return &server{callerUID: uid, reader: reader, identity: openbsd.PeerIdentity, deadline: RequestDeadline, terminate: os.Exit, closeAncillary: closeRights}
}

// serve serializes accepted requests. There is one native read and one live
// session at a time, no request-created worker/process, and a fixed socket backlog.
func (s *server) serve(ctx context.Context, listener *net.UnixListener) error {
	if listener.Addr().Network() != "unixpacket" {
		return ErrRequest
	}
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()
	for {
		conn, err := listener.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		err = s.handle(conn)
		_ = conn.Close()
		if err != nil {
			return err
		} // Malformed kernel ancillary layout is fatal; exit reaps uncertain FDs.
	}
}

func (s *server) handle(conn *net.UnixConn) error {
	expires := time.Now().Add(s.deadline)
	if err := conn.SetDeadline(expires); err != nil {
		return err
	}
	identity, err := s.identity(conn)
	if err != nil || identity.UID != s.callerUID {
		s.respond(conn, Response{Version: Version, Status: "unauthorized"})
		return nil
	}
	data := make([]byte, MaxRequestBytes+1)
	// The hard descriptor limit bounds installation to 128 slots. Never use a
	// received descriptor; close all rights, then reject any ancillary message.
	oob := make([]byte, syscall.CmsgSpace(128*4))
	n, oobn, flags, _, err := conn.ReadMsgUnix(data, oob)
	if oobn > 0 {
		// A caller-supplied descriptor may have a blocking close operation.
		// Cleanup shares the accepted session's native deadline too.
		watchdog := time.AfterFunc(time.Until(expires), func() { s.terminate(70) })
		err := s.closeAncillary(oob[:oobn])
		if !watchdog.Stop() {
			return errors.New("descriptor cleanup deadline")
		}
		if err != nil {
			return err
		}
	}
	if err != nil {
		status := "invalid-request"
		if errors.Is(err, os.ErrDeadlineExceeded) {
			status = "timeout"
		}
		s.respond(conn, Response{Version: Version, Status: status})
		return nil
	}
	if oobn != 0 || flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 {
		s.respond(conn, Response{Version: Version, Status: "invalid-request"})
		return nil
	}
	if _, err := DecodeRequest(data[:n]); err != nil {
		s.respond(conn, Response{Version: Version, Status: "invalid-request"})
		return nil
	}
	// A stuck kernel call cannot be abandoned as an unbounded goroutine. Fail
	// the dedicated helper process; callers report transport failure, never zeros.
	remaining := time.Until(expires)
	if remaining <= 0 {
		return nil
	}
	watchdog := time.AfterFunc(remaining, func() { s.terminate(70) })
	status, err := s.reader.ReadStatus()
	if !watchdog.Stop() {
		return errors.New("native read deadline")
	}
	response := Response{Version: Version, Status: "ready", PF: &status}
	if err != nil {
		response.PF = nil
		response.Status = "native-error"
		if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
			response.Status = "permission-denied"
		}
		if errors.Is(err, openbsd.ErrUnavailable) || errors.Is(err, syscall.ENODEV) || errors.Is(err, syscall.ENOTTY) {
			response.Status = "unsupported"
		}
	}
	s.respond(conn, response)
	return nil
}

func closeRights(oob []byte) error {
	return closeRightsWith(oob, syscall.Close)
}

func closeRightsWith(oob []byte, closeFD func(int) error) error {
	messages, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return errors.New("invalid ancillary layout")
	}
	var closeErr error
	for _, message := range messages {
		if message.Header.Level == syscall.SOL_SOCKET && message.Header.Type == syscall.SCM_RIGHTS {
			fds, err := syscall.ParseUnixRights(&message)
			if err != nil {
				return errors.New("invalid descriptor layout")
			}
			for _, fd := range fds {
				if err := closeFD(fd); err != nil {
					closeErr = errors.New("descriptor cleanup failed")
				}
			}
		}
	}
	return closeErr
}

func (s *server) respond(conn *net.UnixConn, response Response) {
	data, err := json.Marshal(response)
	if err == nil && len(data) <= MaxResponseBytes {
		_, _ = conn.Write(data)
	}
}
