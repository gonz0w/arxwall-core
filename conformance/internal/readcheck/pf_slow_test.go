// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"io"
	"os"
	"syscall"
	"testing"
	"time"
)

func TestPFSlowIdleRequiresServerClosureNoFactsAndNativeBudget(t *testing.T) {
	frame := []byte(`{"version":1,"status":"timeout"}`)
	for _, tc := range []struct {
		data          []byte
		oob, flags    int
		err           error
		elapsed       time.Duration
		closed, valid bool
	}{
		{nil, 0, pfPeerReceiveFlags, io.EOF, 3 * time.Second, true, true},
		{nil, 0, pfPeerReceiveFlags, nil, 3 * time.Second, true, true},
		{frame, 0, syscall.MSG_EOR | pfPeerReceiveFlags, nil, 3 * time.Second, false, true},
		{frame, 0, 0, nil, time.Second, false, false},
		{nil, 0, 0, io.EOF, time.Second, false, false},
		{nil, 0, 0, io.EOF, 5 * time.Second, false, false},
		{nil, 0, 0, os.ErrDeadlineExceeded, 3 * time.Second, false, false},
		{nil, 0, syscall.MSG_EOR, io.EOF, 3 * time.Second, false, false},
		{nil, 1, 0, io.EOF, 3 * time.Second, false, false},
		{frame, 0, syscall.MSG_TRUNC, nil, 3 * time.Second, false, false},
		{frame, 0, syscall.MSG_CTRUNC, nil, 3 * time.Second, false, false},
		{frame, 0, 1 << 20, nil, 3 * time.Second, false, false},
		{[]byte(`{"version":1,"status":"timeout","pf":null}`), 0, 0, nil, 3 * time.Second, false, false},
		{[]byte(`{"version":1,"version":1,"status":"timeout"}`), 0, 0, nil, 3 * time.Second, false, false},
		{[]byte(`{"version":1,"status":"ready","pf":{"enabled":true,"state_count":0}}`), 0, 0, nil, 3 * time.Second, false, false},
		{append(append([]byte{}, frame...), frame...), 0, 0, nil, 3 * time.Second, false, false},
	} {
		closed, valid := pfSlowIdleFrame(tc.data, tc.oob, tc.flags, tc.err, tc.elapsed)
		if closed != tc.closed || valid != tc.valid {
			t.Fatal("idle oracle accepted client timeout, early close, substituted facts or false server EOF")
		}
	}
	if PFRequest("/tmp/fixture/socket", "slow-idle-read") == nil {
		t.Fatal("unqualified slow-client caller accepted")
	}
}
