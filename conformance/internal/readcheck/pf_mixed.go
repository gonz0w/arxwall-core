// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"net/url"
	"time"
)

type MixedEvidence struct {
	Rounds  int           `json:"rounds"`
	Elapsed time.Duration `json:"elapsed_ns"`
	MaxJoin time.Duration `json:"max_join_ns"`
}

// Release both fixed denial probes, the authenticated refresh and the
// selected read together. A failure never leaves another operation unjoined.
func pfMixedRound(ctx context.Context, ops [4]func() bool) bool {
	start := make(chan struct{})
	results := make(chan bool, len(ops))
	for _, op := range ops {
		go func() { <-start; results <- op() }()
	}
	close(start)
	ok := true
	for range ops {
		if !<-results {
			ok = false
		}
	}
	return ok && ctx.Err() == nil
}

func (s *suite) pfMixed(a *client, h *pfHelper, self, socket string, baseline []int, peers [2]pfDeniedPeer) bool {
	const current = "/api/v1/observations/current"
	before, e := s.pfWait(a, "", "ready", "ready")
	if e != nil {
		return false
	}
	started := time.Now()
	var evidence MixedEvidence
	for range 30 {
		roundStart := time.Now()
		deadline := roundStart.Add(2 * time.Second)
		ctx, cancel := context.WithDeadline(s.ctx, deadline)
		path := current + "/pf?generation=" + url.QueryEscape(generation(before))
		pinned := func() bool {
			page, err := api(a, ctx, path, 200)
			return err == nil && pfSelectionUnchanged(before, page)
		}
		var ops [4]func() bool
		for i, peer := range peers {
			ops[i] = func() bool { return pfPeerCommand(ctx, peer.identity, self, peer.mode, socket) == "" }
		}
		ops[2] = func() bool { return refreshObservation(ctx, a) }
		ops[3] = pinned
		ok := pfMixedRound(ctx, ops)
		cancel()
		join := time.Since(roundStart)
		evidence.MaxJoin = max(evidence.MaxJoin, join)
		if !ok || join >= 2*time.Second || waitHistoryPause(s.ctx, time.Until(deadline)) != nil {
			return false
		}
		after, err := api(a, s.ctx, current, 200)
		if err != nil || !summary(after) || !pfSection(after, "") || obj(after["pf"])["state"] != "ready" || obj(after["pf"])["latest_status"] != "ready" || obj(after["observation"])["stopped"] != false {
			return false
		}
		if !pfMixedProgress(generation(before), generation(after), func(id string) (object, error) {
			return api(a, s.ctx, current+"/pf?generation="+url.QueryEscape(id), 200)
		}) {
			return false
		}
		selected, err := api(a, s.ctx, path, 200)
		if err != nil || !pfSelectionUnchanged(before, selected) || !s.pfDescriptorsRestored(h, baseline) {
			return false
		}
		evidence.Rounds++
		before = after
	}
	evidence.Elapsed = time.Since(started)
	if evidence.Elapsed < time.Minute || evidence.Elapsed > 90*time.Second {
		return false
	}
	if pressureRelease == "8.0" {
		s.report.Mixed = &evidence
	}
	return true
}

// A periodic publication can also land in the interval. Check both
// generations so a failed collection cannot hide behind a later success.
func pfMixedProgress(before, after string, read func(string) (object, error)) bool {
	next := nextHistoryGeneration(before)
	if next == "" || !validGeneration(after) {
		return false
	}
	if after == next {
		return true
	}
	if after != nextHistoryGeneration(next) {
		return false
	}
	mid, err := read(next)
	return err == nil && pfSection(mid, next) && obj(mid["pf"])["latest_status"] == "ready" && obj(mid["pf"])["state"] == "ready"
}
