// SPDX-License-Identifier: BSD-3-Clause
package lanverifier

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"time"
)

// Run is the fixed no-argument, inherited-descriptor leaf. The joint native
// loader/TLS/confinement/resource/owner qualification has NOT been established.
// Keep this gate before descriptor adoption, credential reads and all OS work.
func Run() int {
	if !nativeAdmission() || runtime.GOOS != "openbsd" || runtime.GOARCH != "amd64" || len(os.Args) != 1 {
		return 78
	}
	return runInherited()
}

// inheritedStream uses a nonblocking descriptor already checked by the native
// parent. net.FileConn inspects socket options that require network promises.
// The child has no address authority and does not need socket metadata for TLS.
type inheritedStream struct{ *os.File }

func (inheritedStream) LocalAddr() net.Addr  { return nil }
func (inheritedStream) RemoteAddr() net.Addr { return nil }
func inheritedMaterial(fd uintptr, maximum int64) ([]byte, error) {
	f := os.NewFile(fd, "inherited material")
	if f == nil {
		return nil, ErrUnavailable
	}
	s, e := f.Stat()
	if e != nil || !s.Mode().IsRegular() || s.Size() < 1 || s.Size() > maximum {
		_ = f.Close()
		return nil, ErrUnavailable
	}
	b, e := io.ReadAll(io.LimitReader(f, maximum+1))
	closed := f.Close()
	if e != nil || closed != nil || int64(len(b)) != s.Size() || int64(len(b)) > maximum {
		clear(b)
		return nil, ErrUnavailable
	}
	// Native parent checks protected path/FD identity, ownership, exact mode,
	// no links and read-only access before birth and again in that same child.
	return b, nil
}
func sendResult(c io.Writer, b []byte) error {
	n, e := c.Write(b)
	if e != nil || n != len(b) {
		return ErrUnavailable
	}
	return nil
}
func runInherited() (status int) {
	status = 78
	control := os.NewFile(3, "guardian control")
	if control == nil {
		return
	}
	defer func() {
		if control.Close() != nil {
			status = 78
		}
	}()
	accepted := os.NewFile(4, "accepted stream")
	if accepted == nil {
		return
	}
	defer func() {
		if accepted.Close() != nil {
			status = 78
		}
	}()
	// This is only a child work bound. The native guardian alone enforces the
	// challenge's absolute CLOCK_MONOTONIC deadline and original apply deadline.
	end := time.Now().Add(30 * time.Second)
	if control.SetDeadline(end) != nil || accepted.SetDeadline(end) != nil {
		return
	}
	var prefix [8]byte
	if _, e := io.ReadFull(control, prefix[:]); e != nil {
		return
	}
	var e error
	var c *bootstrap
	var apply *preapply
	switch string(prefix[:]) {
	case "ARXVL01\n", "ARXVL02\n":
		var raw [bootstrapSize]byte
		copy(raw[:8], prefix[:])
		if _, e = io.ReadFull(control, raw[8:]); e != nil {
			return
		}
		if string(prefix[:]) == "ARXVL01\n" {
			c, e = parseBootstrap(raw[:])
		} else {
			c, e = parseBootstrapV2(raw[:])
		}
		clear(raw[:])
	case "ARXPL02\n":
		var raw [preapplyHeaderSize]byte
		copy(raw[:8], prefix[:])
		if _, e = io.ReadFull(control, raw[8:]); e != nil {
			return
		}
		n := binary.BigEndian.Uint32(raw[656:660])
		if n < 24 || n > compilerFrameMaximum {
			return
		}
		frame := make([]byte, int(n))
		if _, e = io.ReadFull(control, frame); e != nil {
			clear(frame)
			return
		}
		apply, e = parsePreapply(raw[:], frame)
		clear(frame)
		clear(raw[:])
	default:
		return
	}
	if e != nil {
		return
	}
	cert, e := inheritedMaterial(5, 65536)
	if e != nil {
		return
	}
	key, e := inheritedMaterial(6, 16384)
	if e != nil {
		clear(cert)
		return
	}
	material, e := tls.X509KeyPair(cert, key)
	clear(cert)
	clear(key)
	if e != nil {
		return
	}
	secure := tls.Server(inheritedStream{accepted}, &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, SessionTicketsDisabled: true, Certificates: []tls.Certificate{material}})
	if secure.Handshake() != nil {
		return
	}
	state := secure.ConnectionState()
	if !state.HandshakeComplete || state.DidResume || state.Version != tls.VersionTLS13 {
		return
	}
	if apply != nil {
		q, readErr := readPreapplyRequest(secure)
		action, contentType, body := denied, "text/html; charset=utf-8", []byte("<p>Authorization unavailable.</p>")
		if readErr == nil {
			action, contentType, body = apply.evaluate(q)
			if q.Body != nil && q.Body.Close() != nil {
				return
			}
		}
		if sendResult(control, apply.result(action)) != nil {
			return
		}
		code := http.StatusOK
		if action == authenticatedConfirm {
			var ack [73]byte
			if _, e = io.ReadFull(control, ack[:]); e != nil || string(ack[:8]) != "ARXPS02\n" || !bytes.Equal(ack[8:40], apply.nonce[:]) || !bytes.Equal(ack[40:72], apply.action[:]) || (ack[72] != 1 && ack[72] != 2) {
				return
			}
			if ack[72] == 1 {
				body = []byte("<p>Authorization received; apply not yet registered. Check this job's actual status.</p>")
			} else {
				code = http.StatusConflict
				body = []byte("<p>Authorization unavailable.</p>")
			}
		} else if action == denied {
			code = http.StatusForbidden
		}
		if writePreapplyResponse(secure, code, contentType, body) != nil || secure.CloseWrite() != nil {
			return
		}
		status = 0
		return
	}
	q, e := readRequest(secure)
	action, body := denied, ""
	if e == nil {
		action, body = c.evaluate(q)
		if q.Body != nil && q.Body.Close() != nil {
			return
		}
	}
	if sendResult(control, c.result(action)) != nil {
		return
	}
	switch action {
	case display:
		e = writeResponse(secure, 200, body)
	case authenticatedConfirm:
		// No positive HTTP answer before the same native owner reports known
		// durable settlement. Lost/late replies do not undo an admitted commit.
		var ack [41]byte
		expectedAck := "ARXVS01\n"
		if c.version == 2 {
			expectedAck = "ARXVS02\n"
		}
		if _, e = io.ReadFull(control, ack[:]); e != nil || string(ack[:8]) != expectedAck || !bytes.Equal(ack[8:40], c.nonce[:]) {
			return
		}
		if ack[40] == 1 {
			e = writeResponse(secure, 200, "<p>Policy confirmed.</p>")
		} else if ack[40] == 2 || ack[40] == 3 {
			e = writeResponse(secure, 409, "<p>Confirmation unavailable. Check this job's final state.</p>")
		} else {
			return
		}
	default:
		e = writeResponse(secure, 403, "<p>Confirmation refused.</p>")
	}
	if e != nil || secure.CloseWrite() != nil {
		return
	}
	status = 0
	return
}
