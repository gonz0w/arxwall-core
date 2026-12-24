// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/gonz0w/arxwall-core/internal/gateway"
)

func fixture(t *testing.T, host, hop, lease string) (string, gateway.Bundle) {
	t.Helper()
	raw, e := os.ReadFile("../../tools/installed-gateway/policy.json")
	if e != nil {
		t.Fatal(e)
	}
	if _, _, err := profile(raw); err == nil {
		t.Fatal("accepted legacy policy")
	}
	var v map[string]any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	v["profile"] = "openbsd-8.0-managed-static-v1"
	g := v["gateway_services"].(map[string]any)
	g["wan_mode"] = "static"
	g["wan_addr"] = "198.51.100." + host + "/24"
	g["next_hop"] = "198.51.100." + hop
	g["lan_addr"] = "192.168.51." + host + "/24"
	g["dmz_addr"] = "192.168.60." + host + "/24"
	g["lease"] = lease
	raw, e = json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	key, b, err := profile(raw)
	if err != nil {
		t.Fatal(err)
	}
	return key, b
}

func TestRegistryRecovery(t *testing.T) {
	a, x := fixture(t, "1", "2", "12")
	b, y := fixture(t, "3", "4", "6")
	if a == b || x.ID == y.ID || !compatible(x, y) {
		t.Fatal("invalid managed pair")
	}
	r := registry{strings.Repeat("ab", 32), x, map[string]gateway.Bundle{a: x, b: y}}
	makeRequest := func(kind byte, n uint64, key string) []byte {
		buf := make([]byte, selectorSize)
		copy(buf, "ARXCS02\n")
		binary.BigEndian.PutUint64(buf[72:], n)
		buf[80] = kind
		raw, err := hex.DecodeString(key)
		if err != nil {
			t.Fatal(err)
		}
		return append(buf, raw...)
	}
	boot := makeRequest('B', 4, r.baseline)
	old := makeRequest('T', 6, a)
	pending := makeRequest('P', 7, b)
	recovery := makeRequest('T', 8, a)
	for _, tc := range []struct {
		req []byte
		id  string
		on  bool
	}{{boot, x.ID, false}, {old, x.ID, true}, {pending, y.ID, true}, {recovery, x.ID, true}, {makeRequest('B', 9, a), x.ID, true}} {
		got, on, e := r.resolve(tc.req, tc.req[:selectorSize])
		if e != nil || got.ID != tc.id || on != tc.on {
			t.Fatal("selection mismatch", e)
		}
	}
	if !preparing(old, old, pending[:selectorSize]) {
		t.Fatal("would interrupt final preflight")
	}
	changed := bytes.Clone(pending)
	changed[40] ^= 1
	for _, bad := range [][]byte{changed[:selectorSize], recovery[:selectorSize], pending[:80], makeRequest('P', 9, b)[:selectorSize]} {
		if preparing(old, old, bad) {
			t.Fatal("accepted unrelated pending selection")
		}
	}
	for _, bad := range [][]byte{old, pending[:160], changed, makeRequest('P', 7, r.baseline), makeRequest('P', 7, strings.Repeat("ff", 32))} {
		if _, _, e := r.resolve(bad, pending[:selectorSize]); e == nil {
			t.Fatal("accepted wrong selector or revision")
		}
	}
}

func TestRegistryProtectsLeasesAndRoles(t *testing.T) {
	_, x := fixture(t, "1", "2", "12")
	for _, mutate := range []func(*gateway.Bundle){
		func(b *gateway.Bundle) { b.Internal[1].Name = "em4" },
		func(b *gateway.Bundle) { b.Internal[0].IPv4 = "192.168.52.1/24" },
		func(b *gateway.Bundle) { b.Internal[0].IPv6 = "2001:db8:5::1/64" },
		func(b *gateway.Bundle) { b.DHCPD += "  range 10.0.0.1;\n" },
		func(b *gateway.Bundle) { b.WAN.Name = "em1" },
	} {
		_, y := fixture(t, "3", "4", "6")
		mutate(&y)
		if compatible(x, y) {
			t.Fatal("admitted unsupported topology or allocation change")
		}
	}
}

func TestRestoreDefaultAfterWANReplacement(t *testing.T) {
	_, a := fixture(t, "1", "2", "12")
	key, b := fixture(t, "3", "4", "6")
	r := registry{initial: a, profiles: map[string]gateway.Bundle{key: b}}
	const header = "Routing tables\n\nInternet:\nDestination Gateway Flags Refs Use Mtu Prio Iface\n"
	const old = "default 198.51.100.2 UGS 0 3 - 8 em0\n"
	const next = "default 198.51.100.4 UGS 0 5 - 8 em0\n"
	for _, tc := range []struct {
		out    string
		target gateway.Bundle
		action string
	}{
		{header + old, b, "change"}, {header, b, "add"}, {header + next, b, ""},
		{header + next, a, "change"}, {header, a, "add"}, {header + old, a, ""},
	} {
		if got, e := r.routeAction(tc.target, tc.out); e != nil || got != tc.action {
			t.Fatalf("%s %v", got, e)
		}
	}
	for _, bad := range []string{"", old, header + next + old, header + strings.Replace(old, ".2 ", ".9 ", 1), header + strings.Replace(old, "em0", "em1", 1), header + strings.Replace(old, "UGS", "UG", 1)} {
		if _, e := r.routeAction(a, bad); e == nil {
			t.Fatal("ambiguous default", bad)
		}
	}
}
