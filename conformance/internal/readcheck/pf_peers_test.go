// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"io"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestPFPeerProbeRequiresExactUIDGIDAndSupplementaryGroups(t *testing.T) {
	profiles := []struct {
		mode   string
		ids    [4]int
		groups []int
	}{
		{"wrong-primary-group", [4]int{32765, 32765, 32767, 32767}, nil},
		{"wrong-supplementary-group", [4]int{32765, 32765, 32765, 32765}, []int{32767}},
	}
	for _, p := range profiles {
		if !pfPeerAuthority(p.mode, p.ids, p.groups) {
			t.Fatal("fixed identity refused")
		}
		for i := range p.ids {
			for _, replacement := range []int{0, 32766, 32764} {
				altered := p.ids
				altered[i] = replacement
				if pfPeerAuthority(p.mode, altered, p.groups) {
					t.Fatal("substituted native identity accepted")
				}
			}
		}
		for _, groups := range [][]int{{0}, {32765}, {32767, 32767}, {32767, 0}} {
			if pfPeerAuthority(p.mode, p.ids, groups) {
				t.Fatal("extra or substituted group accepted")
			}
		}
	}
	if pfPeerAuthority("wrong-supplementary-group", profiles[1].ids, nil) || pfPeerAuthority("wrong-primary-group", profiles[0].ids, []int{32767}) || pfPeerAuthority("ready", profiles[0].ids, nil) {
		t.Fatal("group profile or operation widened")
	}
	if pfPeerAuthority("wrong-primary-group", [4]int{32767, 32767, 32767, 32767}, nil) {
		t.Fatal("authorized user cannot prove wrong-UID denial")
	}
}
func TestPFPeerRefusalRequiresNoFactsAndActualBoundedClosure(t *testing.T) {
	good := []byte("{\"version\":1,\"status\":\"unauthorized\"}\n")
	if !pfPeerRefusal(good, time.Second) || !pfPeerClosed(0, 0, 0, io.EOF) || !pfPeerClosed(0, 0, 0, nil) || !pfPeerClosed(0, 0, pfPeerReceiveFlags, io.EOF) {
		t.Fatal("fixed no-fact refusal/EOF refused")
	}
	for _, elapsed := range []time.Duration{-1, 2 * time.Second, 3 * time.Second} {
		if pfPeerRefusal(good, elapsed) {
			t.Fatal("unbounded denial accepted")
		}
	}
	for _, data := range []string{"", `{"version":1,"status":"timeout"}`, `{"version":1,"status":"ready","pf":{"enabled":true,"state_count":0}}`, `{"version":1,"status":"unauthorized","pf":null}`, `{"version":true,"status":"unauthorized"}`, `{"version":1,"version":1,"status":"unauthorized"}`, `{"version":1,"status":"unauthorized"}{}`, "\u2003" + string(good), string(good) + "\u00a0", strings.Repeat(" ", 257)} {
		if pfPeerRefusal([]byte(data), time.Second) {
			t.Fatal("missing, fact-bearing or corrupt denial accepted")
		}
	}
	for _, c := range []struct {
		n, oob, flags int
		e             error
	}{{1, 0, 0, io.EOF}, {0, 1, 0, io.EOF}, {0, 0, syscall.MSG_TRUNC, io.EOF}, {0, 0, syscall.MSG_CTRUNC, io.EOF}, {0, 0, pfPeerReceiveFlags | syscall.MSG_EOR, io.EOF}, {0, 0, pfPeerReceiveFlags | syscall.MSG_TRUNC, io.EOF}, {0, 0, pfPeerReceiveFlags | syscall.MSG_CTRUNC, io.EOF}, {0, 0, 1 << 30, io.EOF}, {0, 0, 0, os.ErrDeadlineExceeded}, {0, 0, 0, errContract}} {
		if pfPeerClosed(c.n, c.oob, c.flags, c.e) {
			t.Fatal("data, rights, truncation or client failure counted as server cleanup")
		}
	}
}
func TestPFPeerModesRefuseOrdinaryComponentCaller(t *testing.T) {
	// Independent component execution uses the ordinary caller UID, never either
	// fixed wrong-UID fixture profile; portable execution also refuses before dial.
	for _, mode := range []string{"wrong-primary-group", "wrong-supplementary-group"} {
		if PFRequest("/tmp/arxwall-unowned-peer-probe", mode) == nil {
			t.Fatal("ordinary authority accepted as fixed wrong peer")
		}
	}
}

func TestPFPeerDiagnosticsExposeOnlyExactFixedStages(t *testing.T) {
	for _, stage := range []pfPeerStage{"authority", "dial", "deadline", "request-write", "denial-read", "denial-frame", "closure-read", "closure-frame", "closure-budget"} {
		if pfPeerDiagnostic([]byte(stage.Error()+"\n")) != string(stage) {
			t.Fatal("fixed failure stage lost")
		}
	}
	for _, raw := range []string{"", "private native error", "fixed PF peer probe failed: dial\nextra", "fixed PF peer probe failed: unknown\n", "fixed PF peer probe failed: dial", "fixed PF peer probe failed: dial\r\n"} {
		if pfPeerDiagnostic([]byte(raw)) != "probe-execution" {
			t.Fatal("unreviewed diagnostic exposed")
		}
	}
}
