// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// A census corroborates the owned Core's child and grandchild. It never
// authorizes signaling a PID. No process identifiers leave the checker.
type counterProcess struct {
	parent int
	nobody bool
	name   string
}

func counterCensus(data []byte) (map[int]counterProcess, bool) {
	if len(data) == 0 || len(data) > 1<<20 || data[len(data)-1] != '\n' {
		return nil, false
	}
	rows := make(map[int]counterProcess)
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		f := strings.Fields(line)
		if len(f) != 5 {
			return nil, false
		}
		var ids [4]int
		for i := range ids {
			n, err := strconv.ParseUint(f[i], 10, 31)
			if err != nil || strconv.FormatUint(n, 10) != f[i] {
				return nil, false
			}
			ids[i] = int(n)
		}
		if _, dup := rows[ids[0]]; dup || ids[0] == 0 {
			return nil, false
		}
		rows[ids[0]] = counterProcess{ids[1], ids[2] == 32767 && ids[3] == 32767, f[4]}
	}
	return rows, true
}

func counterTree(data []byte, core int) ([2]int, bool) {
	rows, ok := counterCensus(data)
	if !ok || !rows[core].nobody {
		return [2]int{}, false
	}
	var tree [2]int
	parent := core
	for i := range tree {
		for pid, row := range rows {
			if row.parent != parent {
				continue
			}
			if pid == core || pid == parent || tree[i] != 0 || !row.nobody || row.name != "netstat" {
				return [2]int{}, false
			}
			tree[i] = pid
		}
		if tree[i] == 0 {
			return [2]int{}, false
		}
		parent = tree[i]
	}
	for _, row := range rows {
		if row.parent == parent {
			return [2]int{}, false
		}
	}
	return tree, true
}

func counterTreeGone(data []byte, core int, tree [2]int) bool {
	rows, ok := counterCensus(data)
	if !ok || !rows[core].nobody || tree[0] <= 0 || tree[1] <= 0 || tree[0] == tree[1] {
		return false
	}
	for pid, row := range rows {
		if pid == tree[0] || pid == tree[1] || row.parent == tree[0] || row.parent == tree[1] {
			return false
		}
	}
	return true
}

func (s *suite) counterProcesses() ([]byte, bool) {
	return command(s.ctx, "/bin/ps", "-axo", "pid=,ppid=,uid=,gid=,ucomm=")
}

const sustainedRounds = 30

func sustainedProgress(first, last string, start, end, minimum int) bool {
	return validGeneration(first) && validGeneration(last) && strings.Split(first, ".")[0] == strings.Split(last, ".")[0] &&
		start >= 0 && end <= 4096 && minimum > 0 && end-start >= minimum && sequence(last) > sequence(first) && sequence(last)-sequence(first) == uint64(end-start)
}

// Sample the ledger on both sides of an idle publication. A periodic tick
// that races the sample invalidates that bracket, never a workload attempt.
func (s *suite) counterBracket(a *client) (string, int, bool) {
	ctx, cancel := context.WithTimeout(s.ctx, 6*time.Second)
	defer cancel()
	for {
		n, ok := nativeCounterAttempts()
		v, e := api(a, ctx, "/api/v1/observations/current", 200)
		m, valid := nativeCounterAttempts()
		if !ok || !valid || e != nil || !summary(v) || obj(v["observation"])["stopped"] != false || obj(v["counters"])["state"] != "ready" {
			return "", 0, false
		}
		if m == n && obj(v["observation"])["collecting"] == false {
			return generation(v), n, true
		}
		if waitHistoryPause(ctx, 50*time.Millisecond) != nil {
			return "", 0, false
		}
	}
}

// Two readers repeat a single immutable selection across a refresh. Drain
// both results even on refresh failure. Every round has its own deadline.
func sustainedRound(ctx context.Context, a *client, raw object) bool {
	path := "/api/v1/observations/current/counters?" + url.Values{"generation": {generation(raw)}, "limit": {"500"}}.Encode()
	results := make(chan bool, 2)
	start := time.Now()
	for range 2 {
		go func() {
			for sample := range 4 {
				if waitHistoryPause(ctx, time.Until(start.Add(time.Duration(sample)*500*time.Millisecond))) != nil {
					results <- false
					return
				}
				page, e := api(a, ctx, path, 200)
				if e != nil || !sameFaultCounterPage(raw, page) {
					results <- false
					return
				}
			}
			results <- true
		}()
	}
	ok := refreshObservation(ctx, a)
	for range 2 {
		if !<-results {
			ok = false
		}
	}
	return ok && ctx.Err() == nil
}

func (s *suite) sustainedCounters(a *client, core *service) bool {
	s.stage = "history-sustained-pinned-reads-refresh-and-cleanup"
	if waitHistoryPause(s.ctx, 10*time.Second) != nil {
		return false
	}
	first, n, ok := s.counterBracket(a)
	if !ok {
		return false
	}
	id := first
	start := time.Now()
	for i := range sustainedRounds {
		deadline := time.Now().Add(2 * time.Second)
		raw, e := s.faultCounterPage(a, id)
		if e != nil {
			return false
		}
		ctx, cancel := context.WithDeadline(s.ctx, deadline)
		passed := sustainedRound(ctx, a, raw)
		cancel()
		if !passed || waitHistoryPause(s.ctx, time.Until(deadline)) != nil {
			return false
		}
		next, m, valid := s.counterBracket(a)
		if !valid || sequence(next) <= sequence(id) || !sustainedProgress(first, next, n, m, i+1) {
			return false
		}
		id = next
	}
	if time.Since(start) < time.Minute || time.Since(start) > 90*time.Second || !s.faultChildCleanup(a, core, id) {
		return false
	}
	s.pass(s.stage)
	return true
}
