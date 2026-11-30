//go:build openbsd

// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"bytes"
	"net"
	"path/filepath"
	"testing"
	"time"
)

// These owned transport substitutes test the independent oracle, not native
// helper policy. Actual product denials are a separate mandatory composition.
func TestPFMalformedNativeExchangeRequiresDenialThenServerEOF(t *testing.T) {
	for _, tc := range []struct {
		name, reply string
		extra       bool
		valid       bool
	}{
		{"canonical", `{"version":1,"status":"invalid-request"}`, false, true},
		{"facts", `{"version":1,"status":"invalid-request","pf":null}`, false, false},
		{"wrong-status", `{"version":1,"status":"unauthorized"}`, false, false},
		{"duplicate", `{"version":1,"version":1,"status":"invalid-request"}`, false, false},
		{"extra-record", `{"version":1,"status":"invalid-request"}`, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "socket")
			l, e := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
			if e != nil {
				t.Fatal("native owned listener unavailable")
			}
			defer l.Close()
			done := make(chan bool, 1)
			packet := pfMalformedPacket("malformed-version")
			go func() {
				c, e := l.AcceptUnix()
				if e != nil {
					done <- false
					return
				}
				defer c.Close()
				if c.SetDeadline(time.Now().Add(3*time.Second)) != nil {
					done <- false
					return
				}
				data := make([]byte, 1025)
				n, e := c.Read(data)
				if e != nil || !bytes.Equal(data[:n], packet) {
					done <- false
					return
				}
				_, e = c.Write([]byte(tc.reply))
				if e == nil && tc.extra {
					_, e = c.Write([]byte("extra"))
				}
				done <- e == nil
			}()
			if (pfDeniedExchange(path, packet, "invalid-request") == nil) != tc.valid {
				t.Fatal("native denial/closure oracle accepted substituted response")
			}
			select {
			case ok := <-done:
				if !ok {
					t.Fatal("native owned server exchange failed")
				}
			case <-time.After(4 * time.Second):
				t.Fatal("native owned server failed to finish")
			}
		})
	}
}
