// SPDX-License-Identifier: BSD-3-Clause
package backend

import (
	"strings"
	"testing"
)

func TestFirewallDecisionStatus(t *testing.T) {
	q := ChangeRequest{Operation: "withdraw", Epoch: strings.Repeat("a", 64), Sequence: "1", ConfirmedRevision: "sha256:" + strings.Repeat("b", 64), CandidateRevision: "sha256:" + strings.Repeat("c", 64), Plan: strings.Repeat("d", 64)}
	r := ChangeResult{Version: 1, State: "closed", Epoch: q.Epoch, Sequence: q.Sequence, Plan: q.Plan, ConfirmedRevision: q.ConfirmedRevision, CandidateRevision: q.CandidateRevision}
	if !r.valid(q, "") {
		t.Fatal("withdrawal result refused")
	}
	q.Operation = "status"
	if !r.valid(q, "") {
		t.Fatal("closure read refused")
	}
	for _, field := range []*string{&r.Epoch, &r.Sequence, &r.Plan, &r.ConfirmedRevision, &r.CandidateRevision, &r.Endpoint, &r.Diff} {
		value := *field
		*field = ""
		if field == &r.Endpoint || field == &r.Diff {
			*field = "unexpected"
		}
		if r.valid(q, "") {
			t.Fatal("incomplete closure")
		}
		*field = value
	}
	r.State = "restored"
	r.Sequence = "3"
	if !r.valid(q, "") {
		t.Fatal("recovery read refused")
	}
	r.State = "confirmed"
	r.ConfirmedRevision = q.CandidateRevision
	if !r.valid(q, "") {
		t.Fatal("confirmation read refused")
	}
	for _, substitute := range []func(*ChangeRequest){
		func(q *ChangeRequest) { q.Epoch = strings.Repeat("f", 64) },
		func(q *ChangeRequest) { q.Sequence = "2" },
		func(q *ChangeRequest) { q.Plan = strings.Repeat("e", 64) },
		func(q *ChangeRequest) { q.CandidateRevision = "sha256:" + strings.Repeat("d", 64) },
	} {
		b := q
		substitute(&b)
		if r.valid(b, "") {
			t.Fatal("substituted attempt")
		}
	}
	r.State = "restored"
	r.ConfirmedRevision = "sha256:" + strings.Repeat("e", 64)
	if r.valid(q, "") {
		t.Fatal("restored a different revision")
	}
}

func TestChangeResponsePinAndIdentity(t *testing.T) {
	r := ChangeResult{State: "handoff", Version: 1, Epoch: strings.Repeat("1", 64), Sequence: "3", Plan: strings.Repeat("2", 64), ConfirmedRevision: "sha256:" + strings.Repeat("a", 64), CandidateRevision: "sha256:" + strings.Repeat("b", 64), Endpoint: "192.0.2.1"}
	q := ChangeRequest{Operation: "open", Epoch: r.Epoch, Sequence: r.Sequence, Plan: r.Plan, ConfirmedRevision: r.ConfirmedRevision, CandidateRevision: r.CandidateRevision, Disconnect: true}
	if !r.valid(q, r.Endpoint) || r.valid(q, "192.0.2.2") {
		t.Fatal("verifier binding")
	}
	q.Plan = strings.Repeat("3", 64)
	if r.valid(q, r.Endpoint) {
		t.Fatal("review substitution")
	}
	q.Operation = "check"
	r.State = "confirmed"
	r.Endpoint = ""
	if r.valid(q, "192.0.2.1") {
		t.Fatal("false confirmation")
	}
	r.State = "restored"
	if !r.valid(q, "192.0.2.1") {
		t.Fatal("restoration")
	}
	r.Sequence = "03"
	if r.valid(q, "192.0.2.1") {
		t.Fatal("sequence")
	}
}
