// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestGatewayDraftRoundTrip(t *testing.T) {
	raw, err := os.ReadFile("../../tools/installed-gateway/policy.json")
	if err != nil {
		t.Fatal(err)
	}
	base := string(raw)
	d := runDraft(t, base, "gateway-export")
	edited := strings.Replace(d, `"lease":"12"`, `"lease":"24"`, 1)
	edited = strings.Replace(edited, `"dns":"local"`, `"dns":"forward"`, 1)
	edited = strings.Replace(edited, `"forwarders":""`, `"forwarders":"192.168.51.5"`, 1)
	next := runDraft(t, base+edited, "gateway-replace")
	if runDraft(t, next, "gateway-export") != edited {
		t.Fatal("lost service settings")
	}
	var bundle, diag bytes.Buffer
	if gatewayCommand([]string{"compile"}, strings.NewReader(edited), &bundle, &diag) != 0 ||
		!strings.Contains(bundle.String(), "default-lease-time 86400;") || !strings.Contains(bundle.String(), "forward-addr: 192.168.51.5") {
		t.Fatal("service configuration does not reflect the edit", diag.String())
	}
	review := runDraft(t, base+next, "review")
	for _, want := range []string{"Changed gateway services", `lease  Before "12"  After "24"`, `forwarders  Before ""  After "192.168.51.5"`} {
		if !strings.Contains(review, want) {
			t.Fatal(review)
		}
	}
	restored := runDraft(t, next+d, "gateway-replace")
	if !strings.Contains(runDraft(t, base+restored, "review"), "No policy intent changes") {
		t.Fatal("unrelated policy changed")
	}
	for _, invalid := range []string{
		base + d + "{}", base + strings.Replace(d, "em2", "em5", 1),
		base + strings.Replace(d, `"lease":"12"`, `"lease":"0"`, 1),
		base + strings.Replace(d, `"lease":"12"`, `"lease":"12","lease":"13"`, 1),
		base + strings.Replace(d, `"lan_dmz":"deny"`, `"lan_dmz":"allow"`, 1),
		example(t, "lan-dmz") + d,
	} {
		var out, diag bytes.Buffer
		if draft([]string{"gateway-replace"}, strings.NewReader(invalid), &out, &diag) != 1 || out.Len() != 0 {
			t.Fatal("invalid edit produced a policy")
		}
	}
}
