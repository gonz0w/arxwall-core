// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestPFMixedRoundJoinsAllOperations(t *testing.T) {
	for fail := -1; fail < 4; fail++ {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		var started, finished atomic.Int32
		barrier := make(chan struct{})
		var ops [4]func() bool
		for i := range ops {
			ops[i] = func() bool {
				if started.Add(1) == 4 {
					close(barrier)
				}
				select {
				case <-barrier:
				case <-ctx.Done():
					return false
				}
				finished.Add(1)
				return i != fail
			}
		}
		ok := pfMixedRound(ctx, ops)
		cancel()
		if ok != (fail < 0) || finished.Load() != 4 {
			t.Fatal("missing operation or masked failure", fail)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	yes := func() bool { return true }
	if pfMixedRound(ctx, [4]func() bool{yes, yes, yes, yes}) {
		t.Fatal("expired round accepted")
	}
}

func TestPFMixedProgressRequiresEveryPublication(t *testing.T) {
	before := generation(pfExample(t, "ready-disabled-zero"))
	first := nextHistoryGeneration(before)
	second := nextHistoryGeneration(first)
	for _, tc := range []struct {
		end, mode string
		want      bool
	}{
		{before, "", false}, {first, "", true}, {second, "ready", true},
		{second, "unavailable", false}, {second, "failed", false}, {second, "substitution", false},
		{nextHistoryGeneration(second), "", false},
	} {
		calls := 0
		got := pfMixedProgress(before, tc.end, func(id string) (object, error) {
			calls++
			if id != first {
				t.Fatal("wrong intermediate selection")
			}
			v := pfExample(t, "ready-disabled-zero")
			obj(v["observation"])["generation"] = id
			switch tc.mode {
			case "unavailable":
				return nil, errContract
			case "failed":
				obj(v["pf"])["latest_status"] = "timeout"
			case "substitution":
				obj(v["observation"])["generation"] = second
			}
			return v, nil
		})
		if got != tc.want || (tc.end == second) != (calls == 1) {
			t.Fatal(tc, got, calls)
		}
	}
}
