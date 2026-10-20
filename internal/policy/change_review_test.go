// SPDX-License-Identifier: BSD-3-Clause
package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"sync"
	"testing"
)

type changeVector struct {
	ID                 string         `json:"id"`
	BaseKind           string         `json:"base_kind"`
	CandidateKind      string         `json:"candidate_kind"`
	Base               string         `json:"base_input_json"`
	Candidate          string         `json:"candidate_input_json"`
	BaseRevision       string         `json:"base_revision"`
	NextRevision       string         `json:"candidate_revision"`
	Expected           string         `json:"expected_export_json"`
	ExpectedHash       string         `json:"expected_export_sha256"`
	ExpectedBytes      int            `json:"expected_export_byte_length"`
	ExpectedBound      int            `json:"expected_conservative_bound"`
	ExpectedObjects    int            `json:"expected_total_input_objects"`
	ExpectedGroups     map[string]int `json:"expected_group_counts"`
	ExpectedManagement bool           `json:"expected_management_changed"`
	ExpectedError      string         `json:"expected_error"`
}

type changeBoundVector struct {
	ID        string `json:"id"`
	Base      int    `json:"base_bytes"`
	Candidate int    `json:"candidate_bytes"`
	Objects   int    `json:"objects"`
	OK        bool   `json:"expected_ok"`
	Bound     int    `json:"expected_bound"`
}

func changeGoldens(t testing.TB) (accepted, rejected []changeVector, bounds []changeBoundVector) {
	t.Helper()
	data, err := os.ReadFile("testdata/change-review-independent.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Provenance struct {
			Oracle  string            `json:"oracle_sha256"`
			Design  string            `json:"design_sha256"`
			Sources map[string]string `json:"source_fixture_sha256"`
		}
		Accepted, Rejected []changeVector
		Bounds             []changeBoundVector `json:"synthetic_helper_bounds"`
	}
	if err = json.Unmarshal(data, &corpus); err != nil {
		t.Fatal(err)
	}
	bindings := map[string]string{"testdata/change-review-oracle.py": corpus.Provenance.Oracle, "../../docs/milestones/M2/policy-change-review.md": corpus.Provenance.Design}
	for name, digest := range corpus.Provenance.Sources {
		bindings["testdata/"+name] = digest
	}
	for path, digest := range bindings {
		b, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		h := sha256.Sum256(b)
		if hex.EncodeToString(h[:]) != digest {
			t.Fatal("independent frozen provenance changed", path)
		}
	}
	if len(corpus.Accepted) != 64 || len(corpus.Rejected) != 6 || len(corpus.Bounds) != 12 {
		t.Fatal("independent corpus incomplete")
	}
	return corpus.Accepted, corpus.Rejected, corpus.Bounds
}

func changeInput(t testing.TB, kind, raw string) *Candidate {
	t.Helper()
	switch kind {
	case "nil":
		return nil
	case "zero":
		return &Candidate{}
	}
	c, e := ParseCandidate([]byte(raw))
	if e != nil {
		t.Fatal("independent candidate refused", e)
	}
	return c
}

func TestIndependentPolicyChangeReview(t *testing.T) {
	accepted, rejected, bounds := changeGoldens(t)
	for _, v := range accepted {
		t.Run(v.ID, func(t *testing.T) {
			base, next := changeInput(t, "", v.Base), changeInput(t, "", v.Candidate)
			before, after := base.Canonical(), next.Canonical()
			r, e := PreviewPolicyChange(base, next)
			if e != nil {
				t.Fatal(e)
			}
			out := r.Export()
			h := sha256.Sum256(out)
			if string(out) != v.Expected || len(out) != v.ExpectedBytes || hex.EncodeToString(h[:]) != v.ExpectedHash || r.BaseRevision() != v.BaseRevision || r.CandidateRevision() != v.NextRevision {
				t.Fatal("independent bytes/hash/revisions differ")
			}
			bound, ok := changeReviewSizeBound(len(before), len(after), v.ExpectedObjects)
			if !ok || bound != v.ExpectedBound || len(out) > bound {
				t.Fatal("independent conservative bound differs")
			}
			var document map[string]json.RawMessage
			if e = json.Unmarshal(out, &document); e != nil {
				t.Fatal(e)
			}
			for group, count := range v.ExpectedGroups {
				var rows []json.RawMessage
				if e = json.Unmarshal(document[group], &rows); e != nil || len(rows) != count {
					t.Fatal("independent group count differs", group)
				}
			}
			if (string(document["management_path"]) != "null") != v.ExpectedManagement {
				t.Fatal("management change missing")
			}
			checkChangeReplay(t, base, next, r)
			out[0] = '!'
			before[0] = '!'
			after[0] = '!'
			if string(r.Export()) != v.Expected || base.Revision() != v.BaseRevision || next.Revision() != v.NextRevision {
				t.Fatal("mutable export escaped detached storage")
			}
			if _, e := ParseCandidate(r.Export()); !errors.Is(e, ErrInput) {
				t.Fatal("review accepted as policy import")
			}
		})
	}
	for _, v := range rejected {
		t.Run(v.ID, func(t *testing.T) {
			r, e := PreviewPolicyChange(changeInput(t, v.BaseKind, v.Base), changeInput(t, v.CandidateKind, v.Candidate))
			if v.ExpectedError != "ErrInput" || !errors.Is(e, ErrInput) || r != nil {
				t.Fatal("unavailable candidate leaked review", e)
			}
		})
	}
	// Synthetic private arithmetic, distinct from the maximum valid parser case.
	for _, v := range bounds {
		t.Run(v.ID, func(t *testing.T) {
			n, ok := changeReviewSizeBound(v.Base, v.Candidate, v.Objects)
			if ok != v.OK || n != v.Bound {
				t.Fatal("independent arithmetic boundary", n, ok)
			}
		})
	}
	for _, r := range []*PolicyChangeReview{nil, {}} {
		if r.Export() != nil || r.BaseRevision() != "" || r.CandidateRevision() != "" {
			t.Fatal("zero review appears available")
		}
	}
}

// This decoder never calls product diff helpers. Apply full before/after rows
// and supplied positions to reconstruct each candidate, rejecting lost context.
func checkChangeReplay(t testing.TB, base, next *Candidate, r *PolicyChangeReview) {
	t.Helper()
	type located struct {
		raw      json.RawMessage
		position int
	}
	rowID := func(raw json.RawMessage) string {
		var row struct{ ID string }
		if e := json.Unmarshal(raw, &row); e != nil || row.ID == "" {
			t.Fatal("snapshot has no identity")
		}
		return row.ID
	}
	readRows := func(raw json.RawMessage) map[string]located {
		var rows []json.RawMessage
		if e := json.Unmarshal(raw, &rows); e != nil {
			t.Fatal(e)
		}
		out := map[string]located{}
		for i, row := range rows {
			id := rowID(row)
			if _, has := out[id]; has {
				t.Fatal("duplicate source ID")
			}
			out[id] = located{row, i}
		}
		return out
	}
	var old, new, review map[string]json.RawMessage
	for _, item := range []struct {
		raw    []byte
		target *map[string]json.RawMessage
	}{{base.Canonical(), &old}, {next.Canonical(), &new}, {r.Export(), &review}} {
		if e := json.Unmarshal(item.raw, item.target); e != nil {
			t.Fatal(e)
		}
	}
	if len(review) != 8 || string(review["version"]) != "1" {
		t.Fatal("closed review envelope differs")
	}
	for key, revision := range map[string]string{"base_revision": base.Revision(), "candidate_revision": next.Revision()} {
		var got string
		if e := json.Unmarshal(review[key], &got); e != nil || got != revision {
			t.Fatal("review revision missing")
		}
	}
	for _, group := range []string{"zones", "services", "rules", "translations"} {
		rows, want := readRows(old[group]), readRows(new[group])
		var changes []map[string]json.RawMessage
		if e := json.Unmarshal(review[group], &changes); e != nil || string(review[group]) == "null" {
			t.Fatal("missing review group", group)
		}
		last := ""
		for _, entry := range changes {
			var id string
			if e := json.Unmarshal(entry["id"], &id); e != nil || id <= last {
				t.Fatal("unordered/duplicate change identity")
			}
			last = id
			ordered := group == "rules"
			fields := 3
			if ordered {
				fields = 5
			}
			if len(entry) != fields {
				t.Fatal("snapshot entry shape differs")
			}
			before, after := entry["before"], entry["after"]
			had, has := string(before) != "null", string(after) != "null"
			if len(before) == 0 || len(after) == 0 || !had && !has {
				t.Fatal("snapshot absence ambiguous")
			}
			previous, exists := rows[id]
			if had != exists || had && (!bytes.Equal(previous.raw, before) || rowID(before) != id) || has && rowID(after) != id {
				t.Fatal("before/after snapshot incomplete")
			}
			position := 0
			if ordered {
				var a, b *int
				if e := json.Unmarshal(entry["before_index"], &a); e != nil {
					t.Fatal(e)
				}
				if e := json.Unmarshal(entry["after_index"], &b); e != nil {
					t.Fatal(e)
				}
				if had != (a != nil) || has != (b != nil) || had && (*a != previous.position || *a < 0 || *a > 511) || has && (*b < 0 || *b > 511) {
					t.Fatal("missing/incorrect literal rule position")
				}
				if had && has && bytes.Equal(before, after) && *a == *b {
					t.Fatal("unchanged rule emitted")
				}
				if has {
					position = *b
				}
			} else if had && has && bytes.Equal(before, after) {
				t.Fatal("unchanged object emitted")
			}
			if has {
				rows[id] = located{after, position}
			} else {
				delete(rows, id)
			}
		}
		if len(rows) != len(want) {
			t.Fatal("changed IDs incomplete", group)
		}
		for id, expected := range want {
			actual, has := rows[id]
			if !has || !bytes.Equal(actual.raw, expected.raw) || group == "rules" && actual.position != expected.position {
				t.Fatal("full change replay failed", group, id)
			}
		}
	}
	if string(review["management_path"]) == "null" {
		if !bytes.Equal(old["management_path"], new["management_path"]) {
			t.Fatal("management change hidden")
		}
	} else {
		var change map[string]json.RawMessage
		if e := json.Unmarshal(review["management_path"], &change); e != nil || len(change) != 2 || !bytes.Equal(change["before"], old["management_path"]) || !bytes.Equal(change["after"], new["management_path"]) || bytes.Equal(change["before"], change["after"]) {
			t.Fatal("management snapshots incomplete")
		}
	}
}

func TestPolicyChangeOldIndependentCatalogs(t *testing.T) {
	for _, file := range []string{"independent.json", "filter-independent.json", "source-nat-independent.json", "publication-independent.json"} {
		data, e := os.ReadFile("testdata/" + file)
		if e != nil {
			t.Fatal(e)
		}
		// Other envelope fields have scalar/object types, so select rows first.
		var envelope map[string]json.RawMessage
		if e = json.Unmarshal(data, &envelope); e != nil {
			t.Fatal(e)
		}
		key := "accepted"
		if file == "independent.json" {
			key = "valid"
		}
		var rows []map[string]json.RawMessage
		if e = json.Unmarshal(envelope[key], &rows); e != nil {
			t.Fatal(e)
		}
		for _, row := range rows {
			var raw string
			inputKey := "policy_json"
			if key == "valid" {
				inputKey = "input_json"
			}
			if e = json.Unmarshal(row[inputKey], &raw); e != nil {
				t.Fatal(e)
			}
			c := changeInput(t, "", raw)
			r, e := PreviewPolicyChange(c, c)
			if e != nil {
				t.Fatal(file, e)
			}
			checkChangeReplay(t, c, c, r)
		}
	}
}

func TestPolicyChangeConcurrentReads(t *testing.T) {
	accepted, _, _ := changeGoldens(t)
	v := accepted[8]
	base, next := changeInput(t, "", v.Base), changeInput(t, "", v.Candidate)
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			for range 4 {
				r, e := PreviewPolicyChange(base, next)
				if e != nil || string(r.Export()) != v.Expected {
					t.Error("concurrent review changed", e)
					return
				}
				out := r.Export()
				out[0] = '!'
				if string(r.Export()) != v.Expected {
					t.Error("mutable concurrent export")
				}
			}
		})
	}
	workers.Wait()
}

func FuzzPolicyChange(f *testing.F) {
	accepted, _, _ := changeGoldens(f)
	for _, v := range accepted {
		f.Add([]byte(v.Base), []byte(v.Candidate))
	}
	f.Fuzz(func(t *testing.T, a, b []byte) {
		base, e := ParseCandidate(a)
		if e != nil {
			return
		}
		next, e := ParseCandidate(b)
		if e != nil {
			return
		}
		before, after := base.Canonical(), next.Canonical()
		oldRevision, nextRevision := base.Revision(), next.Revision()
		r, e := PreviewPolicyChange(base, next)
		if e != nil || r == nil || len(r.Export()) > changeReviewByteLimit || r.BaseRevision() != oldRevision || r.CandidateRevision() != nextRevision {
			t.Fatal("valid bounded pair lost complete review", e)
		}
		checkChangeReplay(t, base, next, r)
		again, e := PreviewPolicyChange(base, next)
		if e != nil || !reflect.DeepEqual(r.Export(), again.Export()) {
			t.Fatal("nondeterministic review")
		}
		out := r.Export()
		out[0] = '!'
		if bytes.Equal(out, r.Export()) || !bytes.Equal(before, base.Canonical()) || !bytes.Equal(after, next.Canonical()) {
			t.Fatal("review mutation escaped")
		}
	})
}
