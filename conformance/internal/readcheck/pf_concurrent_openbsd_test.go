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

// Owned native substitutes qualify the independent cohort oracle. The server
// cannot reply until all eight actual connections and requests have arrived;
// a sequential request/response client cannot pass. Product policy is exercised
// separately by the mandatory RunPF composition against the actual helper.
func TestPFConcurrentNativeCohortRequiresAllRequestsAndServerEOF(t *testing.T) {
	for _, mode := range []string{"canonical", "substituted-ready", "extra-record", "no-server-closure"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "socket")
			l, e := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
			if e != nil {
				t.Fatal("owned native listener unavailable")
			}
			defer l.Close()
			_ = l.SetDeadline(time.Now().Add(4 * time.Second))
			done := make(chan bool, 1)
			go func() {
				peers := make([]*net.UnixConn, 0, pfConcurrentClients)
				defer func() {
					for _, c := range peers {
						_ = c.Close()
					}
				}()
				for range pfConcurrentClients {
					c, e := l.AcceptUnix()
					if e != nil {
						done <- false
						return
					}
					peers = append(peers, c)
					if c.SetDeadline(time.Now().Add(3*time.Second)) != nil {
						done <- false
						return
					}
				}
				replies := make([]string, len(peers))
				seen := map[int]bool{}
				for i, c := range peers {
					b := make([]byte, 129)
					n, e := c.Read(b)
					if e != nil {
						done <- false
						return
					}
					found := -1
					for index := 0; index < pfConcurrentClients; index++ {
						packet, status := pfConcurrentPacket(index)
						if !seen[index] && bytes.Equal(b[:n], packet) {
							found = index
							if status == "ready" {
								replies[i] = `{"version":1,"status":"ready","pf":{"enabled":true,"state_count":7}}`
							} else {
								replies[i] = `{"version":1,"status":"invalid-request"}`
							}
							break
						}
					}
					if found < 0 {
						done <- false
						return
					}
					seen[found] = true
				}
				for i, c := range peers {
					reply := replies[i]
					if i == 0 && mode == "substituted-ready" {
						reply = `{"version":1,"status":"ready","pf":{"enabled":true,"state_count":7},"extra":0}`
					}
					if _, e := c.Write([]byte(reply)); e != nil {
						done <- false
						return
					}
					if i == 0 && mode == "extra-record" {
						if _, e := c.Write([]byte("extra")); e != nil {
							done <- false
							return
						}
					}
					if mode != "no-server-closure" {
						_ = c.Close()
					}
				}
				if mode == "no-server-closure" {
					timer := time.NewTimer(2200 * time.Millisecond)
					<-timer.C
				}
				done <- len(seen) == 8
			}()
			if (pfConcurrentCohort(path) == nil) != (mode == "canonical") {
				t.Fatal("concurrent native oracle accepted substituted or serial exchange")
			}
			select {
			case ok := <-done:
				if !ok {
					t.Fatal("owned native server failed")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("owned native server leaked")
			}
		})
	}
}
