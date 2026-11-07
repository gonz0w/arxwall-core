// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"strings"
	"testing"
)

func TestPFHeldPeerRequiresReciprocalOwnedSocketAndExactBaseline(t *testing.T) {
	header := "USER CMD PID FD DEV INUM MODE R/W SZ|DV\n"
	helper := header + "32766 helper 41 0 4,0 1 20600 r 1,3\n32766 helper 41 1 4,0 1 20600 w 1,3\n32766 helper 41 2 4,0 1 20600 w 1,3\n32766 helper 41 7* unix seqpak 0xabc <-> 0xdef /tmp/fixture/socket\n"
	probe := header + "32767 probe 42 0 4,0 1 20600 r 1,3\n32767 probe 42 1 4,0 1 20600 w 1,3\n32767 probe 42 2 4,0 1 20600 w 1,3\n32767 probe 42 8* unix seqpak 0xdef <-> 0xabc\n"
	baseline := []int{0, 1, 2}
	link, ok := pfHeldPeer([]byte(helper), []byte(probe), 41, 42, baseline, "/tmp/fixture/socket")
	if !ok || link.fd != 7 {
		t.Fatal("owned reciprocal accepted peer refused")
	}
	for _, tc := range []struct {
		helper, probe string
		baseline      []int
	}{
		{strings.Replace(helper, "0xdef", "0xeee", 1), probe, baseline},
		{helper, strings.Replace(probe, "0xabc", "0xeee", 1), baseline},
		{helper, strings.Replace(probe, "0xdef", "0x0", 1), baseline},
		{strings.Replace(helper, "<->", "->", 1), probe, baseline},
		{strings.Replace(helper, "seqpak", "stream", 1), probe, baseline},
		{strings.Replace(helper, "7*", "7", 1), probe, baseline},
		{strings.Replace(helper, " 41 ", " 43 ", 1), probe, baseline},
		{helper, strings.Replace(probe, " 42 ", " 43 ", 1), baseline},
		{strings.Replace(helper, "/tmp/fixture/socket", "/tmp/foreign/socket", 1), probe, baseline},
		{helper, probe, []int{0, 1, 3}},
		{helper, probe, []int{0, 1, 1}},
		{helper + "32766 helper 41 9* unix seqpak 0xaaa <-> 0xbbb\n", probe, baseline},
		{helper, probe + "32767 probe 42 9* unix seqpak 0xaaa <-> 0xbbb\n", baseline},
		{strings.TrimSuffix(helper, "\n"), probe, baseline},
	} {
		if _, ok := pfHeldPeer([]byte(tc.helper), []byte(tc.probe), 41, 42, tc.baseline, "/tmp/fixture/socket"); ok {
			t.Fatal("foreign/closed/substituted/multiple/displaced peer accepted")
		}
	}
	if PFRequest("/tmp/fixture/socket", "held-idle-kill") == nil {
		t.Fatal("unqualified held-session probe accepted")
	}
}

func TestPFHeldLifecycleRejectsPrematureEOFAndPoisonedAcknowledgements(t *testing.T) {
	o := &pfHeldOutput{ready: make(chan struct{})}
	if _, e := o.Write([]byte(pfHeldConnected)); e != nil || !o.matches(pfHeldConnected) {
		t.Fatal("held precondition unavailable")
	}
	if _, e := o.Write([]byte(pfHeldClosed)); e != nil || o.matches(pfHeldConnected) || !o.matches(pfHeldConnected+pfHeldClosed) {
		t.Fatal("already-closed probe qualifies as pending")
	}
	if _, e := o.Write([]byte("extra")); e != nil || o.matches(pfHeldConnected+pfHeldClosed) {
		t.Fatal("extra output qualifies completed lifecycle")
	}
	if _, e := o.Write(make([]byte, 128)); e == nil {
		t.Fatal("unbounded acknowledgement accepted")
	}
}
