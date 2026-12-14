// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestAccessWalkthrough(t *testing.T) {
	base, rule := example(t, "lan-dmz"), example(t, "allow-web")
	facts, flow := example(t, "lan-dmz-network"), example(t, "lan-dmz-flow")
	check := func(policy, request string, wants ...string) {
		t.Helper()
		report := runDraft(t, policy+facts+request, "access")
		for _, want := range append(wants, "Policy sha256:", "Facts sha256:", "Live reachability is unknown") {
			if !strings.Contains(report, want) {
				t.Fatalf("missing %q in %s", want, report)
			}
		}
	}
	check(base, flow, "DENY by rule 1 deny-web")
	next := runDraft(t, base+rule, "add before deny-web")
	check(next, flow, "ALLOW by rule 1 allow-web", "service https", "Later match 2 deny-web",
		"lan 192.0.2.25 -> dmz 198.51.100.20", "tcp port 443")
	check(next, strings.Replace(flow, ".25", ".26", 1), "DENY by rule 2 deny-web")
	check(runDraft(t, next, "move allow-web last"), flow, "DENY by rule 1 deny-web", "Later match 2 allow-web")
	check(runDraft(t, next, "disable allow-web"), flow, "DENY by rule 2 deny-web")
	check(next, strings.Replace(flow, "443", "444", 1), "DENY by default")
	check(next, strings.Replace(flow, "tcp", "udp", 1), "DENY by default")
	check(next, `{"from":"dmz","source":"198.51.100.20","to":"lan","destination":"192.0.2.25","protocol":"tcp","port":443}`, "DENY by default")
	// All three limits include document padding. A full-sized valid
	// request must not be rejected by the aggregate input cap.
	pad := func(s string, n int) string { return s + strings.Repeat(" ", n-len(s)) }
	full := pad(next, 256*1024) + pad(facts, 64*1024) + pad(flow, 1024)
	if !strings.HasPrefix(runDraft(t, full, "access"), "ALLOW by rule 1 allow-web") {
		t.Fatal("exact input limits refused")
	}
	if !strings.Contains(runDraft(t, "", "--help"), "draft access") {
		t.Fatal("missing help")
	}
	if draft([]string{"access"}, strings.NewReader(next+facts+flow), shortOutput{}, io.Discard) == 0 {
		t.Fatal("short write succeeded")
	}
}

func TestAccessRefusesUnknownWithoutVerdict(t *testing.T) {
	base, facts, flow := example(t, "lan-dmz"), example(t, "lan-dmz-network"), example(t, "lan-dmz-flow")
	refuse := func(data string) {
		t.Helper()
		var out, diag bytes.Buffer
		if rc := draft([]string{"access"}, strings.NewReader(data), &out, &diag); rc != 1 || out.Len() != 0 ||
			!strings.Contains(diag.String(), "Access unavailable") || strings.Contains(diag.String(), "private") {
			t.Fatalf("exit %d, stdout %q, stderr %q", rc, out.String(), diag.String())
		}
	}
	for _, bad := range []string{
		"", flow + "{}", flow + strings.Repeat(" ", 1024),
		strings.Replace(flow, "{", `{"port":123,`, 1),
		strings.Replace(flow, "{", `{"private":1,`, 1),
	} {
		refuse(base + facts + bad)
	}
	for _, tc := range [][2]string{
		{".25", ".1"}, {".20", ".255"}, {".25", ".0"},
		{"dmz", "lan"}, {"lan", "private"},
		{"192.0.2.25", "198.51.100.12"}, {"192.0.2.25", "::ffff:192.0.2.25"},
		{"192.0.2.25", "2001:db8::1"}, {"192.0.2.25", "private"},
		{"tcp", "echo"}, {"tcp", "icmp"}, {"443", "0"}, {"443", "65536"}, {"443", "4.43e2"},
	} {
		refuse(base + facts + strings.Replace(flow, tc[0], tc[1], 1))
	}
	refuse(base + flow)
	refuse(base + facts + strings.Repeat(" ", 64*1024) + flow)
	refuse(base + strings.Repeat(" ", 256*1024) + facts + flow)
	refuse(base + strings.Replace(facts, "listeners", "private", 1) + flow)
	// Without any access rules a missing route must still refuse, never default deny.
	empty := runDraft(t, base, "remove deny-web")
	refuse(empty + strings.Replace(facts, "198.51.100.0/24", "198.51.100.0/28", 1) + flow)
}
