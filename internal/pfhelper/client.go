// SPDX-License-Identifier: BSD-3-Clause
package pfhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/gonz0w/arxwall-core/internal/platform/openbsd"
)

var (
	ErrClient    = errors.New("PF helper client configuration refused")
	ErrPeer      = errors.New("PF helper authority refused")
	ErrResponse  = errors.New("PF helper response malformed")
	ErrTransport = errors.New("PF helper connection unavailable")
)

// Client consumes one fixed read operation. It never starts a privileged process,
// replaces a socket, retries a request or accepts a native selector.
type Client struct {
	path     string
	group    uint32
	identity func(*net.UnixConn) (openbsd.Identity, error)
	inspect  func(string, uint32) error
	network  string
}

func NewClient(path string) (*Client, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(path) > 100 || strings.ContainsRune(path, 0) ||
		os.Getuid() <= 0 || os.Getuid() > 1<<31-1 || os.Getuid() != os.Geteuid() || os.Getgid() <= 0 || os.Getgid() > 1<<31-1 || os.Getgid() != os.Getegid() {
		return nil, ErrClient
	}
	if !clientSupported() {
		return nil, openbsd.ErrUnavailable
	}
	return &Client{path: path, group: uint32(os.Getegid()), identity: openbsd.PeerIdentity, inspect: inspectSocket, network: "unixpacket"}, nil
}

func inspectSocket(path string, group uint32) error {
	f, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return ErrPeer
		}
		return ErrTransport
	}
	if err := secureParent(filepath.Dir(path), group); err != nil {
		return ErrPeer
	}
	stat, ok := f.Sys().(*syscall.Stat_t)
	if !ok || f.Mode()&os.ModeSocket == 0 || f.Mode().Perm() != 0660 || stat.Uid != 0 || stat.Gid != group {
		return ErrPeer
	}
	return nil
}

func (c *Client) Read(ctx context.Context) (Response, error) {
	if c == nil || c.identity == nil || c.inspect == nil {
		return Response{}, ErrClient
	}
	ctx, cancel := context.WithTimeout(ctx, RequestDeadline)
	defer cancel()
	expires, _ := ctx.Deadline()
	// The parent deadline can pass before its timer delivers cancellation.
	// A socket deadline alone does not cover inspection or decoding.
	budgetError := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !time.Now().Before(expires) {
			return context.DeadlineExceeded
		}
		return nil
	}
	if err := budgetError(); err != nil {
		return Response{}, err
	}
	if err := c.inspect(c.path, c.group); err != nil {
		return Response{}, err
	}
	if err := budgetError(); err != nil {
		return Response{}, err
	}
	dialer := net.Dialer{}
	connection, err := dialer.DialContext(ctx, c.network, c.path)
	if err != nil {
		return Response{}, clientError(ctx, err)
	}
	defer connection.Close()
	conn, ok := connection.(*net.UnixConn)
	if !ok {
		return Response{}, ErrTransport
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if err := conn.SetDeadline(expires); err != nil {
		return Response{}, ErrTransport
	}
	if err := budgetError(); err != nil {
		return Response{}, err
	}
	peer, err := c.identity(conn)
	// The helper binds while root, before its permanent drop. OpenBSD records
	// the listener's bind-time identity, not its later worker identity.
	if err != nil || peer.UID != 0 {
		return Response{}, ErrPeer
	}
	if err := budgetError(); err != nil {
		return Response{}, err
	}
	request := []byte(`{"version":1,"operation":"pf-status"}`)
	n, _, err := conn.WriteMsgUnix(request, nil, nil)
	if err != nil || n != len(request) {
		return Response{}, clientError(ctx, err)
	}
	data := make([]byte, MaxResponseBytes+1)
	// Header-only control space cannot install a received descriptor on the
	// qualified OpenBSD kernel. Ancillary/truncation/EMSGSIZE is still refused.
	n, control, flags, _, err := conn.ReadMsgUnix(data, make([]byte, syscall.CmsgLen(0)))
	if errors.Is(err, syscall.EMSGSIZE) || control != 0 || flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 {
		return Response{}, ErrResponse
	}
	if err != nil {
		return Response{}, clientError(ctx, err)
	}
	if err := budgetError(); err != nil {
		return Response{}, err
	}
	response, err := DecodeResponse(data[:n])
	if err != nil {
		return Response{}, err
	}
	if err := budgetError(); err != nil {
		return Response{}, err
	}
	return response, nil
}

func clientError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		return context.DeadlineExceeded
	}
	if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
		return ErrPeer
	}
	return ErrTransport
}

// fields is strict at each private protocol object: duplicate/unknown keys and
// alternate types never acquire native facts. Public additive JSON is separate.
func fields(data []byte, allowed map[string]bool) (map[string]json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	first, err := d.Token()
	if err != nil || first != json.Delim('{') {
		return nil, ErrResponse
	}
	values := map[string]json.RawMessage{}
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok || !allowed[name] || values[name] != nil {
			return nil, ErrResponse
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return nil, ErrResponse
		}
		values[name] = value
	}
	last, err := d.Token()
	var extra any
	if err != nil || last != json.Delim('}') || d.Decode(&extra) != io.EOF {
		return nil, ErrResponse
	}
	return values, nil
}

func DecodeResponse(data []byte) (Response, error) {
	if len(data) == 0 || len(data) > MaxResponseBytes || !utf8.Valid(data) {
		return Response{}, ErrResponse
	}
	v, err := fields(data, map[string]bool{"version": true, "status": true, "pf": true})
	if err != nil || string(v["version"]) != "1" {
		return Response{}, ErrResponse
	}
	r := Response{Version: Version}
	if json.Unmarshal(v["status"], &r.Status) != nil {
		return Response{}, ErrResponse
	}
	switch r.Status {
	case "ready":
		f, err := fields(v["pf"], map[string]bool{"enabled": true, "state_count": true})
		var enabled *bool
		var states *uint64
		if err != nil || json.Unmarshal(f["enabled"], &enabled) != nil || json.Unmarshal(f["state_count"], &states) != nil || enabled == nil || states == nil {
			return Response{}, ErrResponse
		}
		r.PF = &openbsd.PFStatus{Enabled: *enabled, StateCount: *states}
	case "unauthorized", "invalid-request", "timeout", "permission-denied", "unsupported", "native-error":
		if _, present := v["pf"]; present {
			return Response{}, ErrResponse
		}
	default:
		return Response{}, ErrResponse
	}
	return r, nil
}
