// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"time"
)

const pfConcurrentClients = 8

// Each fixed cohort holds eight live connections before releasing any request.
// Its four native reads alternate with four already-qualified malformed vectors.
func pfConcurrentPacket(index int) ([]byte, string) {
	if index < 0 || index >= pfConcurrentClients {
		return nil, ""
	}
	if index%2 == 0 {
		return []byte(`{"version":1,"operation":"pf-status"}`), "ready"
	}
	return pfMalformedPacket([]string{"malformed-version", "malformed-duplicate", "malformed-operation", "malformed-empty-object"}[index/2]), "invalid-request"
}

// Re-encoding fixes exact keys, duplicates, ordering, scalar types and uint64
// range without importing product code. Native facts may legitimately vary
// between reads; independent native/public parity remains a separate check.
func pfConcurrentReply(data []byte, status string) bool {
	if status == "invalid-request" {
		return pfNoFactDenial(data, 0, status)
	}
	if status != "ready" || len(data) > 256 {
		return false
	}
	var frame struct {
		Version int    `json:"version"`
		Status  string `json:"status"`
		PF      *struct {
			Enabled    bool   `json:"enabled"`
			StateCount uint64 `json:"state_count"`
		} `json:"pf"`
	}
	if json.Unmarshal(data, &frame) != nil || frame.Version != 1 || frame.Status != status || frame.PF == nil {
		return false
	}
	canonical, e := json.Marshal(frame)
	return e == nil && bytes.Equal(bytes.Trim(data, " \t\r\n"), canonical)
}

func pfConcurrentExchange(c *net.UnixConn, packet []byte, status string, expires time.Time) error {
	if c.SetDeadline(expires) != nil {
		return pfPeerStage("deadline")
	}
	n, oob, e := c.WriteMsgUnix(packet, nil, nil)
	if e != nil || n != len(packet) || oob != 0 {
		return pfPeerStage("request-write")
	}
	data, control := make([]byte, 257), make([]byte, syscall.CmsgSpace(0))
	n, oob, flags, _, e := c.ReadMsgUnix(data, control)
	if e != nil {
		return pfPeerStage("denial-read")
	}
	if oob != 0 || flags&^(syscall.MSG_EOR|pfPeerReceiveFlags) != 0 || !pfConcurrentReply(data[:n], status) {
		return pfPeerStage("denial-frame")
	}
	n, oob, flags, _, e = c.ReadMsgUnix(data, control)
	if !pfPeerClosed(n, oob, flags, e) {
		return pfPeerStage("closure-frame")
	}
	if !time.Now().Before(expires) {
		return pfPeerStage("closure-budget")
	}
	return nil
}

func pfConcurrentCohort(path string) error {
	connections := make([]*net.UnixConn, 0, pfConcurrentClients)
	defer func() {
		for _, c := range connections {
			_ = c.Close()
		}
	}()
	// All dials share one setup budget; no request writes happen in this phase.
	setup := time.Now().Add(time.Second)
	for i := 0; i < pfConcurrentClients; i++ {
		c, e := (&net.Dialer{Deadline: setup}).Dial("unixpacket", path)
		if e != nil {
			return pfPeerStage("dial")
		}
		connections = append(connections, c.(*net.UnixConn))
	}
	if !time.Now().Before(setup) {
		return pfPeerStage("deadline")
	}
	release := make(chan struct{})
	results := make(chan error, pfConcurrentClients)
	var waiting sync.WaitGroup
	waiting.Add(pfConcurrentClients)
	var expires time.Time
	for i, c := range connections {
		go func(index int, connection *net.UnixConn) {
			waiting.Done()
			<-release
			packet, status := pfConcurrentPacket(index)
			results <- pfConcurrentExchange(connection, packet, status, expires)
		}(i, c)
	}
	waiting.Wait()
	expires = time.Now().Add(2 * time.Second)
	close(release)
	var failure error
	// Drain every result before closing connections; client-side closure can
	// never supply the server EOF required by a successful exchange.
	for range connections {
		if e := <-results; e != nil && failure == nil {
			failure = e
		}
	}
	return failure
}

func pfConcurrentRequest(path string) error {
	groups, e := syscall.Getgroups()
	ids := [4]int{os.Getuid(), os.Geteuid(), os.Getgid(), os.Getegid()}
	if runtime.GOOS != "openbsd" || runtime.GOARCH != "amd64" || e != nil || !pfMalformedAuthority(ids, groups) || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return pfPeerStage("authority")
	}
	return pfConcurrentCohort(path)
}
