// SPDX-License-Identifier: BSD-3-Clause
package pfruleworker

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/arxwall-core/internal/platform/openbsd"
)

func transportFrame(t *testing.T, large bool) []byte {
	t.Helper()
	facts := openbsd.PFRules{Scope: "main-labelled-only", Counters: []openbsd.PFRuleCounter{}}
	if large {
		facts.Scanned = 512
		for i := 0; i < 512; i++ {
			facts.Counters = append(facts.Counters, openbsd.PFRuleCounter{Number: uint32(i), Label: strings.Repeat("<&>", 21), Evaluations: ^uint64(0), PacketsIn: ^uint64(0), BytesIn: ^uint64(0), PacketsOut: ^uint64(0), BytesOut: ^uint64(0), StateCreations: ^uint64(0)})
		}
	}
	data, err := Encode(facts)
	if err != nil {
		t.Fatal(err)
	}
	if large && len(data) <= 128*1024 {
		t.Fatal("large stream fixture too small")
	}
	return data
}

func TestConnectedStreamBoundsAndEOF(t *testing.T) {
	for _, mode := range []string{"ready", "large", "empty", "malformed", "trailing", "overflow", "no-eof", "canceled", "peer"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(transportTempDir(t), "socket")
			listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			server, err := listener.AcceptUnix()
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			frame := transportFrame(t, mode == "large")
			done := make(chan error, 1)
			go func() {
				defer server.Close()
				_ = server.SetDeadline(time.Now().Add(2 * time.Second))
				request, err := io.ReadAll(io.LimitReader(server, 129))
				if mode == "peer" || mode == "canceled" {
					if len(request) != 0 {
						done <- errors.New("request before authority/cancellation check")
					} else {
						done <- nil
					}
					return
				}
				if err != nil || string(request) != Request {
					done <- errors.New("wrong request or missing write EOF")
					return
				}
				switch mode {
				case "empty":
					frame = nil
				case "malformed":
					frame = []byte(`{"version":1}`)
				case "trailing":
					frame = append(frame, '\n')
				case "overflow":
					frame = bytes.Repeat([]byte("x"), MaxFrameBytes+1)
				}
				for len(frame) > 0 {
					size := min(len(frame), 701)
					if _, err = server.Write(frame[:size]); err != nil {
						break
					}
					frame = frame[size:]
				}
				if mode == "no-eof" {
					time.Sleep(200 * time.Millisecond)
				}
				done <- nil
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			if mode == "no-eof" {
				cancel()
				ctx, cancel = context.WithTimeout(context.Background(), 40*time.Millisecond)
			}
			if mode == "canceled" {
				cancel()
			}
			defer cancel()
			identity := func(*net.UnixConn) (openbsd.Identity, error) {
				if mode == "peer" {
					return openbsd.Identity{UID: 42, GID: 42}, nil
				}
				return openbsd.Identity{}, nil
			}
			facts, err := readConnected(ctx, client, identity)
			_ = client.Close()
			if mode == "ready" || mode == "large" {
				want, _ := Decode(transportFrame(t, mode == "large"))
				if err != nil || !reflect.DeepEqual(facts, want) {
					t.Fatal("stream facts differ", err)
				}
			} else {
				expected := map[string]error{"empty": ErrTransport, "malformed": ErrFrame, "trailing": ErrFrame, "overflow": ErrWorkerLimit, "no-eof": context.DeadlineExceeded, "canceled": context.Canceled, "peer": ErrPeer}[mode]
				if !errors.Is(err, expected) || facts.Counters != nil || facts.Scope != "" {
					t.Fatal("failure acquired facts", err)
				}
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestConnectedPublicRefusesAndClosesUnsupportedProfile(t *testing.T) {
	if transportSupported() {
		t.Skip("native public profile has dedicated tests")
	}
	path := filepath.Join(transportTempDir(t), "socket")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	server, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	facts, err := ReadConnected(context.Background(), conn)
	if !errors.Is(err, openbsd.ErrUnavailable) || facts.Counters != nil {
		t.Fatal("unsupported profile acquired facts", err)
	}
	if _, err := conn.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Fatal("client retained connection")
	}
	_ = server.SetReadDeadline(time.Now().Add(time.Second))
	data, err := io.ReadAll(server)
	if err != nil || len(data) != 0 {
		t.Fatal("unsupported client sent bytes", err)
	}
	if _, err := ReadConnected(context.Background(), nil); !errors.Is(err, ErrClient) {
		t.Fatal("nil connection accepted")
	}
}

func transportTempDir(t *testing.T) string {
	t.Helper()
	path, err := os.MkdirTemp("/tmp", "arx-rc-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(path) })
	return path
}

func TestConnectedCancellationDuringReply(t *testing.T) {
	path := filepath.Join(transportTempDir(t), "socket")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_ = server.SetDeadline(time.Now().Add(2 * time.Second))
		request, err := io.ReadAll(io.LimitReader(server, 129))
		if err != nil || string(request) != Request {
			done <- errors.New("cancellation fixture request")
			cancel()
			return
		}
		_, err = server.Write([]byte(`{"version":1`))
		cancel() // Cancel while a partial reply remains open; EOF is not supplied.
		done <- err
	}()
	facts, err := readConnected(ctx, client, func(*net.UnixConn) (openbsd.Identity, error) { return openbsd.Identity{}, nil })
	if !errors.Is(err, context.Canceled) || facts.Counters != nil || facts.Scope != "" {
		t.Fatal("canceled partial reply acquired facts", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestRuleTransportProfile(t *testing.T) {
	for _, tc := range []struct {
		release, arch string
		want          bool
	}{
		{"7.9", "amd64", true}, {"8.0", "amd64", true},
		{"8.0", "arm64", false}, {"7.9", "386", false},
		{"7.8", "amd64", false}, {"8.1", "amd64", false},
		{"8.00", "amd64", false}, {"8.0-current", "amd64", false},
		{"7.9-stable", "amd64", false}, {"", "amd64", false},
	} {
		if got := ruleTransportProfile(tc.release, tc.arch); got != tc.want {
			t.Errorf("release %q arch %q: got %t, want %t", tc.release, tc.arch, got, tc.want)
		}
	}
}
