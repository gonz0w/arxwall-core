// SPDX-License-Identifier: BSD-3-Clause
package policy

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// These synthetic source literals exercise conversion and refusals, not the
// provenance of a kernel observation, native readiness, or an installed owner.
// Execution remains UNRUN until an authorized OpenBSD target is available.
func observedFixture(t testing.TB) (*Candidate, []byte, []byte, string) {
	t.Helper()
	vectors, _ := publicationVectors(t)
	v := vectors[0]
	if v.ID != "tcp-port-remap" {
		t.Fatal("independent fixture changed")
	}
	c, err := ParseCandidate([]byte(v.Policy))
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := os.ReadFile("testdata/observed-independent.json")
	if err != nil {
		t.Fatal(err)
	}
	return c, []byte(v.Facts), snapshot, v.Expected.PF
}

func TestObservedFactsPreserveProtectedIntentAndActualTopology(t *testing.T) {
	c, protected, snapshot, expectedPF := observedFixture(t)
	facts, err := FactsFromObserved(c, protected, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	preview, err := CompilePublications(c, facts)
	if err != nil || string(preview.PF()) != expectedPF {
		t.Fatal("actual interface/route projection changed independent PF literal", err)
	}
	if !bytes.Contains(facts, []byte(`"protected_prefixes":["2001:db8:feed::/48","203.0.113.128/25"]`)) {
		t.Fatal("protected intent was not preserved/canonicalized")
	}
	// Enumeration order is not identity. Reorder complete records, never source
	// candidate fields, and require the same derived facts.
	var s map[string]any
	if err := json.Unmarshal(snapshot, &s); err != nil {
		t.Fatal(err)
	}
	s["interfaces"] = append(s["interfaces"].([]any),
		map[string]any{"name": "enc0", "index": 30, "flags": 0, "xflags": 0, "mtu": 0, "addresses": []any{}},
		map[string]any{"name": "lo0", "index": 31, "flags": 9, "xflags": 0, "mtu": 32768, "addresses": []any{"::1/128"}})
	for _, prefix := range []string{"::ffff:0.0.0.0/96", "2002::/24", "2002:7f00::/24", "2002:e000::/20", "2002:ff00::/24"} {
		s["routes"] = append(s["routes"].([]any), map[string]any{
			"prefix": prefix, "interface": "lo0", "flags": 0x84b, "priority": 8, "gateway": "::1", "expires": 0, "mtu": 32768,
		})
	}
	for _, field := range []string{"interfaces", "routes"} {
		rows := s[field].([]any)
		for a, b := 0, len(rows)-1; a < b; a, b = a+1, b-1 {
			rows[a], rows[b] = rows[b], rows[a]
		}
	}
	reordered, _ := json.Marshal(s)
	again, err := FactsFromObserved(c, protected, reordered)
	if err != nil || !bytes.Equal(facts, again) {
		t.Fatal("kernel enumeration order changed facts", err)
	}
}

func TestObservedFactsRejectUnknownDriftAndAmbiguity(t *testing.T) {
	c, protected, original, _ := observedFixture(t)
	cases := map[string]func(map[string]any){
		"unknown-field":                  func(s map[string]any) { s["authority"] = true },
		"wrong-release-profile":          func(s map[string]any) { s["profile"] = "observed-openbsd79-static-v1" },
		"routing-domain":                 func(s map[string]any) { s["routing_domain"] = 1 },
		"duplicate-index":                func(s map[string]any) { s["interfaces"].([]any)[0].(map[string]any)["index"] = 1 },
		"down-zone":                      func(s map[string]any) { s["interfaces"].([]any)[0].(map[string]any)["flags"] = 2 },
		"active-zero-mtu":                func(s map[string]any) { s["interfaces"].([]any)[0].(map[string]any)["mtu"] = 0 },
		"autoconf-zone":                  func(s map[string]any) { s["interfaces"].([]any)[0].(map[string]any)["xflags"] = 32 },
		"unknown-xflags":                 func(s map[string]any) { s["interfaces"].([]any)[0].(map[string]any)["xflags"] = 2048 },
		"lost-protected-gateway-address": func(s map[string]any) { s["interfaces"].([]any)[2].(map[string]any)["addresses"] = []any{} },
		"unselected-more-specific-output": func(s map[string]any) {
			s["routes"] = append(s["routes"].([]any), map[string]any{"prefix": "203.0.113.0/25", "interface": "lo1", "flags": 2049, "priority": 8, "gateway": "", "expires": 0, "mtu": 0})
		},
		"duplicate-route":         func(s map[string]any) { s["routes"] = append(s["routes"].([]any), s["routes"].([]any)[0]) },
		"multipath":               func(s map[string]any) { s["routes"].([]any)[0].(map[string]any)["flags"] = 264195 },
		"dynamic-route":           func(s map[string]any) { s["routes"].([]any)[0].(map[string]any)["priority"] = 28 },
		"expiring-ordinary-route": func(s map[string]any) { s["routes"].([]any)[0].(map[string]any)["expires"] = 1 },
		"mapped-forwarding-route": func(s map[string]any) {
			s["routes"] = append(s["routes"].([]any), map[string]any{"prefix": "::ffff:0.0.0.0/96", "interface": "em0", "flags": 0x843, "priority": 8, "gateway": "2001:db8::1", "expires": 0, "mtu": 0})
		},
		"invented-local-host": func(s map[string]any) {
			s["routes"] = append(s["routes"].([]any), map[string]any{"prefix": "203.0.113.40/32", "interface": "em0", "flags": 2097157, "priority": 1, "gateway": "", "expires": 0, "mtu": 0})
		},
		"wrong-neighbor-output": func(s map[string]any) {
			s["routes"] = append(s["routes"].([]any), map[string]any{"prefix": "192.0.2.10/32", "interface": "em0", "flags": 1029, "priority": 4, "gateway": "", "expires": 999, "mtu": 0})
		},
		"unknown-listener-field": func(s map[string]any) {
			s["listeners"] = []any{map[string]any{"address": "0.0.0.0", "protocol": "tcp", "port": 443, "pid": 1}}
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			var s map[string]any
			if err := json.Unmarshal(original, &s); err != nil {
				t.Fatal(err)
			}
			change(s)
			b, _ := json.Marshal(s)
			if facts, err := FactsFromObserved(c, protected, b); err == nil || facts != nil {
				t.Fatal("unsupported/ambiguous observation returned facts", err)
			}
		})
	}
	for _, bad := range [][]byte{nil, append(bytes.Clone(original), 'x'), []byte(strings.Repeat(" ", 65537))} {
		if facts, err := FactsFromObserved(c, protected, bad); err == nil || facts != nil {
			t.Fatal("unframed or over-bound data returned facts")
		}
	}
	if facts, err := FactsFromObserved(nil, protected, original); err == nil || facts != nil {
		t.Fatal("nil candidate returned facts")
	}
}

func TestObservedListenersReachExistingPublicationRefusal(t *testing.T) {
	c, protected, original, _ := observedFixture(t)
	for _, address := range []string{"198.51.100.1", "0.0.0.0", "::"} {
		var s map[string]any
		if err := json.Unmarshal(original, &s); err != nil {
			t.Fatal(err)
		}
		s["listeners"] = []any{map[string]any{"address": address, "protocol": "tcp", "port": 8443}}
		b, _ := json.Marshal(s)
		facts, err := FactsFromObserved(c, protected, b)
		if err != nil {
			t.Fatal("valid observation must remain exact DATA", err)
		}
		if preview, err := CompilePublications(c, facts); err == nil || preview != nil {
			t.Fatal("listener overlap/legacy conservative wildcard refusal was lost")
		}
	}
}

func TestObservedFactsOmitOnlyProvenHostRows(t *testing.T) {
	c, protected, original, expectedPF := observedFixture(t)
	var s map[string]any
	if err := json.Unmarshal(original, &s); err != nil {
		t.Fatal(err)
	}
	s["routes"] = append(s["routes"].([]any),
		map[string]any{"prefix": "192.0.2.10/32", "interface": "em1", "flags": 1029, "priority": 4, "gateway": "", "expires": 999, "mtu": 0},
		map[string]any{"prefix": "192.0.2.1/32", "interface": "lo1", "flags": 2097157, "priority": 1, "gateway": "", "expires": 0, "mtu": 0},
		map[string]any{"prefix": "192.0.2.255/32", "interface": "em1", "flags": 4194309, "priority": 4, "gateway": "", "expires": 0, "mtu": 0})
	// An unrelated UDP listener is retained as DATA without blocking this TCP
	// publication. An expiring neighbor is not mistaken for an expiring route.
	s["listeners"] = []any{map[string]any{"address": "::", "protocol": "udp", "port": 53}}
	b, _ := json.Marshal(s)
	facts, err := FactsFromObserved(c, protected, b)
	if err != nil {
		t.Fatal(err)
	}
	preview, err := CompilePublications(c, facts)
	if err != nil || string(preview.PF()) != expectedPF {
		t.Fatal("proven local/neighbor/broadcast rows changed route semantics", err)
	}
	if !bytes.Contains(facts, []byte(`"address":"::"`)) {
		t.Fatal("listener was dropped")
	}
}
