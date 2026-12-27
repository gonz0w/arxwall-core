// SPDX-License-Identifier: BSD-3-Clause
package pfhelper

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/arxwall-core/internal/platform/openbsd"
)

func TestResponseValidationAndPrecision(t *testing.T) {
	for _, data := range []string{`{"version":1,"status":"ready","pf":{"enabled":false,"state_count":0}}`, `{"version":1,"status":"ready","pf":{"enabled":true,"state_count":18446744073709551615}}`, `{"version":1,"status":"unauthorized"}`, `{"version":1,"status":"timeout"}`, `{"version":1,"status":"unsupported"}`} {
		if _, err := DecodeResponse([]byte(data)); err != nil {
			t.Fatal("valid private response")
		}
	}
	r, _ := DecodeResponse([]byte(`{"version":1,"status":"ready","pf":{"enabled":false,"state_count":18446744073709551615}}`))
	if r.PF == nil || r.PF.Enabled || r.PF.StateCount != ^uint64(0) {
		t.Fatal("lost bool/uint64 facts")
	}
	for _, data := range []string{
		`null`, `{}`, `{"version":1,"status":"future"}`, `{"version":1,"version":1,"status":"timeout"}`,
		`{"version":1.0,"status":"timeout"}`, `{"version":"1","status":"timeout"}`, `{"version":2,"status":"timeout"}`,
		`{"version":1,"status":"ready"}`, `{"version":1,"status":"ready","pf":null}`,
		`{"version":1,"status":"ready","pf":{"enabled":false}}`,
		`{"version":1,"status":"ready","pf":{"enabled":null,"state_count":0}}`,
		`{"version":1,"status":"ready","pf":{"enabled":false,"enabled":true,"state_count":0}}`,
		`{"version":1,"status":"ready","pf":{"enabled":false,"state_count":"0"}}`,
		`{"version":1,"status":"ready","pf":{"enabled":false,"state_count":18446744073709551616}}`,
		`{"version":1,"status":"ready","pf":{"enabled":false,"state_count":-1}}`,
		`{"version":1,"status":"ready","pf":{"enabled":false,"state_count":0,"path":"/dev/pf"}}`,
		`{"version":1,"status":"timeout","pf":null}`, `{"version":1,"status":"timeout","extra":false}`,
		`{"version":1,"status":"timeout"} {}`, strings.Repeat("x", MaxResponseBytes+1), string([]byte{0xff}),
	} {
		if _, err := DecodeResponse([]byte(data)); err == nil {
			t.Fatal("malformed response acquired facts")
		}
	}
}

func clientFixture(t *testing.T, identity openbsd.Identity, stalled bool) (*Client, <-chan []byte) {
	t.Helper()
	directory, err := os.MkdirTemp("/tmp", "arx-pfc-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	path := filepath.Join(directory, "socket")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	requests := make(chan []byte, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := l.AcceptUnix()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		data := make([]byte, MaxRequestBytes)
		n, _, _, _, _ := conn.ReadMsgUnix(data, nil)
		requests <- data[:n]
		if stalled {
			var b [1]byte
			_, _ = conn.Read(b[:])
			return
		}
		_, _ = conn.Write([]byte(`{"version":1,"status":"ready","pf":{"enabled":true,"state_count":18446744073709551615}}`))
	}()
	t.Cleanup(func() { l.Close(); <-done })
	return &Client{path: path, group: 1, network: "unix", inspect: func(string, uint32) error { return nil }, identity: func(*net.UnixConn) (openbsd.Identity, error) { return identity, nil }}, requests
}

// Model a parent deadline that passed before cancellation was delivered.
type expiredParent struct{ context.Context }

func (expiredParent) Deadline() (time.Time, bool) { return time.Unix(1, 0), true }

func TestExpiredBudgetSkipsSocketInspection(t *testing.T) {
	c := &Client{
		inspect: func(string, uint32) error {
			t.Error("inspected PF socket after deadline")
			return ErrPeer
		},
		identity: func(*net.UnixConn) (openbsd.Identity, error) {
			t.Fatal("looked up peer after deadline")
			return openbsd.Identity{}, ErrPeer
		},
	}
	r, err := c.Read(expiredParent{context.Background()})
	if !errors.Is(err, context.DeadlineExceeded) || r.PF != nil {
		t.Fatalf("expired read returned %+v, %v", r, err)
	}
}

func TestCancelDuringPeerLookupSendsNoRequest(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c, requests := clientFixture(t, openbsd.Identity{}, false)
	c.identity = func(*net.UnixConn) (openbsd.Identity, error) {
		cancel()
		return openbsd.Identity{}, nil
	}
	r, err := c.Read(ctx)
	if !errors.Is(err, context.Canceled) || r.PF != nil {
		t.Fatalf("canceled read returned %+v, %v", r, err)
	}
	select {
	case request := <-requests:
		if len(request) != 0 {
			t.Fatal("sent PF request after cancellation")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("PF fixture did not finish")
	}
}

func TestFixedExchangePeerDenialAndCancellation(t *testing.T) {
	c, requests := clientFixture(t, openbsd.Identity{UID: 0}, false)
	r, err := c.Read(context.Background())
	if err != nil || r.PF == nil || r.PF.StateCount != ^uint64(0) || string(<-requests) != `{"version":1,"operation":"pf-status"}` {
		t.Fatal("fixed operation/precision")
	}
	c, requests = clientFixture(t, openbsd.Identity{UID: 1}, false)
	if _, err := c.Read(context.Background()); !errors.Is(err, ErrPeer) || len(<-requests) != 0 {
		t.Fatal("untrusted peer received request")
	}
	c, _ = clientFixture(t, openbsd.Identity{UID: 0}, true)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := c.Read(ctx); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > time.Second {
		t.Fatal("stalled response escaped cancellation")
	}
}

func TestClientPathAndUnsupportedProfiles(t *testing.T) {
	for _, path := range []string{"", "socket", "/tmp/../socket", "/tmp/invalid\x00", "/" + strings.Repeat("x", 100)} {
		if _, err := NewClient(path); !errors.Is(err, ErrClient) {
			t.Fatal("invalid path accepted")
		}
	}
	if !clientSupported() && os.Getuid() > 0 && os.Getuid() == os.Geteuid() && os.Getgid() > 0 && os.Getgid() == os.Getegid() {
		if _, err := NewClient("/tmp/arx-helper/socket"); !errors.Is(err, openbsd.ErrUnavailable) {
			t.Fatal("portable native impersonation")
		}
	}
	path := filepath.Join(t.TempDir(), "socket")
	if os.WriteFile(path, nil, 0600) != nil {
		t.Fatal("fixture")
	}
	if err := inspectSocket(path, 1); !errors.Is(err, ErrPeer) {
		t.Fatal("unprivileged parent trusted")
	}
}

func FuzzDecodeResponse(f *testing.F) {
	f.Add([]byte(`{"version":1,"status":"ready","pf":{"enabled":false,"state_count":0}}`))
	f.Add([]byte(`{"version":1,"status":"timeout"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := DecodeResponse(data)
		if err == nil && (r.PF != nil) != (r.Status == "ready") {
			t.Fatal("error acquired PF facts")
		}
	})
}
