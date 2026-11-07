//go:build openbsd

// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"bytes"
	"errors"
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestPFHeldNativeClientRequiresIdleSilenceAndNoFactServerEOF(t *testing.T) {
	for _, mode := range []string{"eof", "facts", "timeout-frame", "withheld-eof"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "socket")
			l, e := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
			if e != nil {
				t.Fatal("owned native listener unavailable")
			}
			defer l.Close()
			_ = l.SetDeadline(time.Now().Add(6 * time.Second))
			done := make(chan bool, 1)
			go func() {
				c, e := l.AcceptUnix()
				if e != nil {
					done <- false
					return
				}
				defer c.Close()
				if c.SetDeadline(time.Now().Add(50*time.Millisecond)) != nil {
					done <- false
					return
				}
				var b [1]byte
				n, e := c.Read(b[:])
				var timeout net.Error
				if n != 0 || !errors.As(e, &timeout) || !timeout.Timeout() || c.SetDeadline(time.Now().Add(6*time.Second)) != nil {
					done <- false
					return
				}
				if mode == "facts" || mode == "timeout-frame" {
					frame := `{"version":1,"status":"ready","pf":{"enabled":true,"state_count":0}}`
					if mode == "timeout-frame" {
						frame = `{"version":1,"status":"timeout"}`
					}
					if _, e := c.Write([]byte(frame)); e != nil {
						done <- false
						return
					}
				}
				if mode == "withheld-eof" {
					<-time.After(5200 * time.Millisecond)
				}
				done <- true
			}()
			c, e := net.DialTimeout("unixpacket", path, time.Second)
			if e != nil {
				t.Fatal("owned client unavailable")
			}
			defer c.Close()
			var output bytes.Buffer
			err := pfHeldClient(c.(*net.UnixConn), &output)
			if (err == nil) != (mode == "eof") || mode == "eof" && output.String() != pfHeldConnected+pfHeldClosed || mode != "eof" && output.String() != pfHeldConnected {
				t.Fatal("facts/timeout/client-deadline supplies false EOF")
			}
			select {
			case ok := <-done:
				if !ok {
					t.Fatal("native idle oracle failed")
				}
			case <-time.After(7 * time.Second):
				t.Fatal("native idle oracle leaked")
			}
		})
	}
}
