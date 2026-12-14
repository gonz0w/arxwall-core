//go:build openbsd && amd64 && cgo

// SPDX-License-Identifier: BSD-3-Clause
package management

import (
	"bytes"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
)

// Synthetic socket pairs exercise framing only, never caller admission.
func TestPlanningOpenBSDStream(t *testing.T) {
	for _, name := range []string{"fragmented", "short", "trailing", "ancillary"} {
		t.Run(name, func(t *testing.T) {
			pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
			if err != nil {
				t.Fatal(err)
			}
			var ends [2]*net.UnixConn
			for i, fd := range pair {
				f := os.NewFile(uintptr(fd), "socket")
				c, err := net.FileConn(f)
				f.Close()
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				if err = c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
					t.Fatal(err)
				}
				ends[i] = c.(*net.UnixConn)
			}
			frame := make([]byte, 256)
			copy(frame, "ARXGS02\n")
			frame[176], frame[216] = 1, 2
			file, err := os.Open(os.DevNull)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			peer := ends[1]
			done := make(chan error, 1)
			go func() {
				b, err := io.ReadAll(io.LimitReader(peer, 161))
				want := authorityRequest()
				if err != nil || !bytes.Equal(b, want[:]) {
					done <- ErrPlanning
					return
				}
				if name == "ancillary" {
					_, _, err = peer.WriteMsgUnix(frame, syscall.UnixRights(int(file.Fd())), nil)
				} else {
					data := frame
					if name == "short" {
						data = data[:255]
					}
					if name == "trailing" {
						data = append(data, 0)
					}
					if _, err = peer.Write(data[:13]); err == nil {
						_, err = peer.Write(data[13:])
					}
				}
				if err == nil {
					err = peer.CloseWrite()
				}
				done <- err
			}()
			got, err := authorityExchange(ends[0])
			if e := <-done; e != nil {
				t.Fatal(e)
			}
			if name == "fragmented" {
				if err != nil || !bytes.Equal(got, frame) {
					t.Fatal("complete reply refused")
				}
			} else if err == nil || got != nil {
				t.Fatal("invalid reply returned data")
			}
		})
	}
}

func TestPlanningOpenBSDNoImplicitRole(t *testing.T) {
	if os.Getuid() == 0 || os.Getuid() == 65534 {
		if p, err := LoadPlanner(); p != nil || err == nil {
			t.Fatal("ineligible role admitted")
		}
	}
	if s, err := NewPlanningServer(nil, nil, testCredential(), &Planner{}); err != ErrPlanning || s != nil {
		t.Fatal("empty planner admitted")
	}
}
