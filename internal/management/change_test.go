// SPDX-License-Identifier: BSD-3-Clause
package management

import (
	"context"
	"strings"
	"testing"
)

func TestFirewallChangeStale(t *testing.T) {
	calls := 0
	c := &changeRelay{principal: [32]byte{1}, exchange: func(_ context.Context, req []byte, limit int) ([]byte, error) {
		calls++
		if req[8] != 3 {
			t.Fatal("stale request reached another operation")
		}
		raw := make([]byte, 256)
		copy(raw, "ARXGS02\n")
		raw[176] = 1
		raw[216] = 2
		return raw, nil
	}}
	q := changeRequest{Version: 1, Operation: "current", Session: strings.Repeat("a", 64)}
	a, e := c.run(context.Background(), q)
	if e != nil || a.Sequence != "0" {
		t.Fatal("current")
	}
	q.Operation = "plan"
	q.Epoch = a.Epoch
	q.Sequence = "1"
	q.ConfirmedRevision = a.ConfirmedRevision
	q.Policy = "{}"
	if _, e = c.run(context.Background(), q); e == nil || calls != 2 {
		t.Fatal("stale tuple")
	}
}
