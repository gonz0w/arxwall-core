// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"strings"
	"testing"
	"time"
)

func TestPFMalformedDenialRejectsFactsWrongStatusAndCorruptFrames(t *testing.T) {
	good := []byte("{\"version\":1,\"status\":\"invalid-request\"}\n")
	if !pfNoFactDenial(good, time.Second, "invalid-request") {
		t.Fatal("canonical denial refused")
	}
	for _, status := range []string{"unauthorized", "ready", "timeout", "", `invalid-request"}`} {
		if pfNoFactDenial(good, time.Second, status) {
			t.Fatal("wrong or unreviewed expected status accepted")
		}
	}
	for _, elapsed := range []time.Duration{-1, 2 * time.Second, 3 * time.Second} {
		if pfNoFactDenial(good, elapsed, "invalid-request") {
			t.Fatal("client deadline or invalid interval accepted")
		}
	}
	for _, data := range []string{"", `{"version":1,"status":"unauthorized"}`, `{"version":1,"status":"ready","pf":{"enabled":true,"state_count":0}}`, `{"version":1,"status":"invalid-request","pf":null}`, `{"version":1,"version":1,"status":"invalid-request"}`, `{"version":true,"status":"invalid-request"}`, `{"version":1,"status":"invalid-request"}{}`, "\u2003" + string(good), string(good) + "\u00a0", strings.Repeat(" ", 257)} {
		if pfNoFactDenial([]byte(data), time.Second, "invalid-request") {
			t.Fatal("fact-bearing, extra-field or corrupt denial accepted")
		}
	}
}

func TestPFMalformedAuthorityRejectsSubstitutedIDsAndGroups(t *testing.T) {
	ids := [4]int{32767, 32767, 32767, 32767}
	if !pfMalformedAuthority(ids, nil) {
		t.Fatal("fixed authorized identity refused")
	}
	for i := range ids {
		for _, value := range []int{0, 32765, 32766} {
			other := ids
			other[i] = value
			if pfMalformedAuthority(other, nil) {
				t.Fatal("substituted real/effective identity accepted")
			}
		}
	}
	for _, groups := range [][]int{{0}, {32767}, {32765, 32767}} {
		if pfMalformedAuthority(ids, groups) {
			t.Fatal("supplementary groups accepted")
		}
	}
}

func TestPFMalformedModesRefuseOrdinaryCallerAndUnknownPackets(t *testing.T) {
	for _, mode := range append(append([]string{}, pfMalformedModes...), "malformed-custom", "malformed-") {
		if PFRequest("/tmp/arxwall-unowned-malformed-probe", mode) == nil {
			t.Fatal("ordinary caller admitted to native fixture")
		}
	}
	for _, mode := range []string{"malformed-custom", "ready", "malformed-"} {
		if pfMalformedPacket(mode) != nil {
			t.Fatal("unreviewed request packet admitted")
		}
	}
}
