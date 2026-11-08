// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"bytes"
	"testing"
)

func TestPFConcurrentFramesRejectSubstitutedFactsAndDenials(t *testing.T) {
	ready := `{"version":1,"status":"ready","pf":{"enabled":true,"state_count":18446744073709551615}}`
	for _, tc := range []struct {
		body, status string
		valid        bool
	}{
		{ready, "ready", true},
		{`{"version":1,"status":"ready","pf":{"enabled":false,"state_count":0}}`, "ready", true},
		{`{"version":1,"status":"invalid-request"}`, "invalid-request", true},
		{ready, "invalid-request", false},
		{`{"version":1,"status":"invalid-request"}`, "ready", false},
		{`{"version":1,"status":"ready","pf":{"enabled":true}}`, "ready", false},
		{`{"version":1,"status":"ready","pf":{"state_count":0}}`, "ready", false},
		{`{"version":1,"status":"ready","pf":{"enabled":true,"state_count":null}}`, "ready", false},
		{`{"version":1,"status":"ready","pf":{"enabled":null,"state_count":0}}`, "ready", false},
		{`{"version":1,"status":"ready","pf":{"enabled":true,"state_count":18446744073709551616}}`, "ready", false},
		{`{"version":1,"status":"ready","pf":{"enabled":true,"state_count":-1}}`, "ready", false},
		{`{"version":1,"status":"ready","pf":{"enabled":true,"state_count":"0"}}`, "ready", false},
		{`{"version":1,"status":"ready","pf":{"enabled":true,"state_count":0,"state_count":0}}`, "ready", false},
		{`{"version":1,"version":1,"status":"ready","pf":{"enabled":true,"state_count":0}}`, "ready", false},
		{`{"version":1,"status":"ready","pf":{"enabled":true,"state_count":0},"extra":0}`, "ready", false},
		{ready + `{}`, "ready", false},
		{`{"version":1,"status":"invalid-request","pf":null}`, "invalid-request", false},
		{ready, "timeout", false},
	} {
		if pfConcurrentReply([]byte(tc.body), tc.status) != tc.valid {
			t.Fatal("substituted concurrent response accepted")
		}
	}
}

func TestPFConcurrentCohortHasOnlyFixedMixedRequests(t *testing.T) {
	reads, denials := 0, 0
	for i := 0; i < pfConcurrentClients; i++ {
		packet, status := pfConcurrentPacket(i)
		if status == "ready" {
			reads++
			if !bytes.Equal(packet, []byte(`{"version":1,"operation":"pf-status"}`)) {
				t.Fatal("unfixed read")
			}
		} else if status == "invalid-request" {
			denials++
			if len(packet) == 0 || bytes.Equal(packet, []byte(`{"version":1,"operation":"pf-status"}`)) {
				t.Fatal("false denial vector")
			}
		} else {
			t.Fatal("unknown status")
		}
	}
	if reads != 4 || denials != 4 {
		t.Fatal("cohort no longer has eight mixed clients")
	}
	for _, i := range []int{-1, 8, 100} {
		if b, status := pfConcurrentPacket(i); b != nil || status != "" {
			t.Fatal("unbounded vector selection")
		}
	}
	if PFRequest("/tmp/fixture/socket", "concurrent-mixed") == nil {
		t.Fatal("unqualified caller accepted")
	}
}
