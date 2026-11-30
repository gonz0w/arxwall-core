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

// Both actual connections and the queued healthy packet must arrive before any
// response. Native substitutes exercise optional timeout+EOF and withheld EOF;
// product behavior remains a separate mandatory RunPF check.
func TestPFSlowNativeCohortRequiresQueuedPacketAndBothServerClosures(t *testing.T) {
	for _, mode := range []string{"canonical-eof", "canonical-timeout", "early-idle", "timeout-facts", "idle-no-closure", "ready-no-closure"} {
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
				peers := make([]*net.UnixConn, 0, 2)
				defer func() {
					for _, c := range peers {
						_ = c.Close()
					}
				}()
				for range 2 {
					c, e := l.AcceptUnix()
					if e != nil {
						done <- false
						return
					}
					peers = append(peers, c)
					if c.SetDeadline(time.Now().Add(6*time.Second)) != nil {
						done <- false
						return
					}
				}
				b := make([]byte, 129)
				n, e := peers[1].Read(b)
				if e != nil || !bytes.Equal(b[:n], []byte(`{"version":1,"operation":"pf-status"}`)) {
					done <- false
					return
				}
				// The first actual connection must have sent no bytes. Its own
				// short server-side read deadline is a fixture assertion only.
				if peers[0].SetReadDeadline(time.Now().Add(50*time.Millisecond)) != nil {
					done <- false
					return
				}
				n, e = peers[0].Read(b)
				var timeout net.Error
				if n != 0 || !errors.As(e, &timeout) || !timeout.Timeout() || peers[0].SetDeadline(time.Now().Add(6*time.Second)) != nil {
					done <- false
					return
				}
				if mode != "early-idle" {
					<-time.After(2100 * time.Millisecond)
				}
				if mode == "canonical-timeout" || mode == "idle-no-closure" || mode == "timeout-facts" {
					frame := `{"version":1,"status":"timeout"}`
					if mode == "timeout-facts" {
						frame = `{"version":1,"status":"timeout","pf":null}`
					}
					if _, e := peers[0].Write([]byte(frame)); e != nil {
						done <- false
						return
					}
				}
				if mode != "idle-no-closure" {
					_ = peers[0].Close()
				}
				if _, e := peers[1].Write([]byte(`{"version":1,"status":"ready","pf":{"enabled":true,"state_count":7}}`)); e != nil {
					done <- false
					return
				}
				if mode != "ready-no-closure" {
					_ = peers[1].Close()
				}
				if mode == "idle-no-closure" || mode == "ready-no-closure" {
					<-time.After(3100 * time.Millisecond)
				}
				done <- true
			}()
			canonical := mode == "canonical-eof" || mode == "canonical-timeout"
			if (pfSlowCohort(path) == nil) != canonical {
				t.Fatal("native slow-client oracle accepted serial/substituted/early/withheld closure")
			}
			select {
			case ok := <-done:
				if !ok {
					t.Fatal("owned native transport oracle failed")
				}
			case <-time.After(7 * time.Second):
				t.Fatal("owned native transport oracle leaked")
			}
		})
	}
}
