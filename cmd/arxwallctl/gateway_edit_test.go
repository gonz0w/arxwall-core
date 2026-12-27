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

func TestManagedStaticGatewayEdit(t *testing.T) {
	raw, err := os.ReadFile("../../tools/installed-gateway/policy.json")
	if err != nil {
		t.Fatal(err)
	}
	base := strings.NewReplacer("openbsd-8.0-gateway-services-v1", "openbsd-8.0-managed-static-v1",
		`"wan_mode": "dhcp"`, `"wan_mode": "static"`,
		`"wan_addr": ""`, `"wan_addr": "198.51.100.1/24"`,
		`"next_hop": ""`, `"next_hop": "198.51.100.2"`).Replace(string(raw))
	a := runDraft(t, base, "gateway-export")
	b := strings.NewReplacer(".1/24", ".3/24", "198.51.100.2", "198.51.100.4", `"lease":"12"`, `"lease":"6"`).Replace(a)
	next := runDraft(t, base+b, "gateway-static")
	review := runDraft(t, base+next, "review")
	for _, change := range []string{`wan_addr  Before "198.51.100.1/24"  After "198.51.100.3/24"`, `next_hop  Before "198.51.100.2"  After "198.51.100.4"`, "192.168.51.3/24", "192.168.60.3/24", `lease  Before "12"  After "6"`} {
		if !strings.Contains(review, change) {
			t.Fatal(review)
		}
	}
	if runDraft(t, next+a, "gateway-static") != runDraft(t, base+a, "gateway-static") {
		t.Fatal("failed to restore A")
	}
	for _, tc := range []struct{ action, input string }{
		{"gateway-replace", base + b},
		{"gateway-static", string(raw) + b},
		{"gateway-static", base + strings.Replace(b, "192.168.51.3/24", "192.168.52.3/24", 1)},
		{"gateway-static", base + strings.Replace(b, "198.51.100.3/24", "198.51.100.3/25", 1)},
		{"gateway-static", base + strings.Replace(b, "em0", "em5", 1)},
		{"gateway-static", base + strings.Replace(b, "2001:db8:48::", "2001:db8:49::", 1)},
		{"gateway-static", base + strings.Replace(b, "198.51.100.4", "198.51.100.3", 1)},
	} {
		var out, diag bytes.Buffer
		if draft([]string{tc.action}, strings.NewReader(tc.input), &out, &diag) != 1 || out.Len() != 0 {
			t.Fatal("invalid change accepted", tc.action)
		}
	}
}
