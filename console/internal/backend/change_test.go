// SPDX-License-Identifier: BSD-3-Clause
package backend

import (
	"strings"
	"testing"
)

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
