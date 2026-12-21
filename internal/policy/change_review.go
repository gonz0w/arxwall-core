// SPDX-License-Identifier: BSD-3-Clause
package policy

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strconv"
)

const changeReviewByteLimit = 1024 * 1024

var ErrChangeReviewLimit = errors.New("policy change review limit")

// PolicyChangeReview compares supplied intent, never current/native authority,
// effective exposure or activation safety. Its zero value is unavailable.
type PolicyChangeReview struct {
	data            []byte
	base, candidate string
}

func (r *PolicyChangeReview) Export() []byte {
	if r == nil {
		return nil
	}
	return slices.Clone(r.data)
}

func (r *PolicyChangeReview) BaseRevision() string {
	if r == nil {
		return ""
	}
	return r.base
}

func (r *PolicyChangeReview) CandidateRevision() string {
	if r == nil {
		return ""
	}
	return r.candidate
}

// PreviewPolicyChange returns complete changed object snapshots and exact rule
// positions from two immutable parsed Candidates. It creates no plan or grant.
func PreviewPolicyChange(base, candidate *Candidate) (*PolicyChangeReview, error) {
	old, oldCount, err := changeDocument(base)
	if err != nil {
		return nil, err
	}
	next, nextCount, err := changeDocument(candidate)
	if err != nil {
		return nil, err
	}
	bound, ok := changeReviewSizeBound(len(base.data), len(candidate.data), oldCount+nextCount)
	if !ok {
		return nil, ErrChangeReviewLimit
	}
	oldRevision, nextRevision := base.Revision(), candidate.Revision()
	review := map[string]any{
		"version": json.Number("1"), "base_revision": oldRevision,
		"candidate_revision": nextRevision, "management_path": nil,
	}
	for _, key := range []string{"zones", "services", "rules", "translations"} {
		review[key] = changedObjects(old[key].([]any), next[key].([]any), key == "rules")
	}
	if !reflect.DeepEqual(old["gateway_services"], next["gateway_services"]) {
		review["gateway_services"] = map[string]any{"before": old["gateway_services"], "after": next["gateway_services"]}
	}
	if !reflect.DeepEqual(old["management_path"], next["management_path"]) {
		review["management_path"] = map[string]any{"before": old["management_path"], "after": next["management_path"]}
	}
	data := canonical(review)
	if len(data) > bound || len(data) > changeReviewByteLimit {
		return nil, ErrChangeReviewLimit
	}
	return &PolicyChangeReview{data, oldRevision, nextRevision}, nil
}

// Only privately constructed Candidates enter here; no alternate parser or
// public unvalidated map construction is exposed by this component.
func changeDocument(c *Candidate) (map[string]any, int, error) {
	if c == nil || len(c.data) == 0 {
		return nil, 0, ErrInput
	}
	v, err := decode(c.data, 256*1024)
	if err != nil {
		return nil, 0, err
	}
	m, ok := policyObject(v)
	if !ok {
		return nil, 0, ErrInput
	}
	count := 0
	for key, maximum := range map[string]int{"zones": 16, "services": 256, "rules": 512, "translations": 128} {
		rows, ok := array(m[key], 0, maximum)
		if !ok {
			return nil, 0, ErrInput
		}
		count += len(rows)
	}
	return m, count, nil
}

func changedObjects(before, after []any, ordered bool) []any {
	type row struct {
		value any
		index int
	}
	old, next := map[string]row{}, map[string]row{}
	ids := map[string]struct{}{}
	for i, raw := range before {
		id := text(raw.(map[string]any)["id"])
		old[id] = row{raw, i}
		ids[id] = struct{}{}
	}
	for i, raw := range after {
		id := text(raw.(map[string]any)["id"])
		next[id] = row{raw, i}
		ids[id] = struct{}{}
	}
	orderedIDs := make([]string, 0, len(ids))
	for id := range ids {
		orderedIDs = append(orderedIDs, id)
	}
	slices.Sort(orderedIDs)
	changes := []any{}
	for _, id := range orderedIDs {
		a, had := old[id]
		b, has := next[id]
		if had == has && reflect.DeepEqual(a.value, b.value) && (!ordered || a.index == b.index) {
			continue
		}
		entry := map[string]any{"id": id, "before": a.value, "after": b.value}
		if ordered {
			entry["before_index"], entry["after_index"] = nil, nil
			if had {
				entry["before_index"] = json.Number(strconv.Itoa(a.index))
			}
			if has {
				entry["after_index"] = json.Number(strconv.Itoa(b.index))
			}
		}
		changes = append(changes, entry)
	}
	return changes
}

// Snapshot bytes already occur in the two source catalogs. The checked fixed
// allowance covers repeated IDs, entry framing, positions and root metadata.
func changeReviewSizeBound(baseBytes, candidateBytes, objects int) (int, bool) {
	if objects < 0 || objects > 1824 {
		return 0, false
	}
	n := 512 + 160*objects
	for _, size := range []int{baseBytes, candidateBytes} {
		if size < 0 || size > changeReviewByteLimit-n {
			return 0, false
		}
		n += size
	}
	return n, true
}
