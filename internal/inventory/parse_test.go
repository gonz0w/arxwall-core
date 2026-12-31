// SPDX-License-Identifier: BSD-3-Clause
package inventory

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

func fixture(t testing.TB, n string) []byte {
	t.Helper()
	b, e := os.ReadFile("../../tools/native-spike/testdata/openbsd-7.9/" + n)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func routeFixture(t testing.TB, family int) []byte {
	t.Helper()
	s := string(fixture(t, "netstat-rn.txt"))
	if family == 4 {
		s = strings.Split(s, "Internet6:")[0]
	} else {
		s = "Routing tables\n\nInternet6:" + strings.Split(s, "Internet6:")[1]
	}
	return []byte(s)
}
func TestNativeFormatFacts(t *testing.T) {
	os, e := parseOS(fixture(t, "os.txt"))
	if e != nil || os.Release != "7.9" {
		t.Fatalf("OS: %+v %v", os, e)
	}
	ifs, e := parseInterfaces(fixture(t, "ifconfig-a.txt"))
	if e != nil || len(ifs) != 4 {
		t.Fatalf("interfaces: %+v %v", ifs, e)
	}
	if ifs[0].Index != 3 || len(ifs[0].Addresses) != 3 || ifs[0].Addresses[1].IP != "fe80::1%lo0" || ifs[2].MTU != nil {
		t.Fatalf("address/index/missing MTU semantics: %+v", ifs)
	}
	counts, e := parseCounters(fixture(t, "netstat-inb.txt"))
	if e != nil || len(counts) != 4 || counts[1].ReceivedBytes != 4508616 || counts[1].SentBytes != 181050 || counts[2].Name != "enc0" {
		t.Fatalf("counter deduplication: %+v %v", counts, e)
	}
	r4, e := parseRoutes(routeFixture(t, 4), 4)
	if e != nil || len(r4) != 8 || r4[0].Destination != "224.0.0.0/4" || r4[3].MTU != nil || r4[0].MTULocked != nil {
		t.Fatalf("IPv4: %+v %v", r4, e)
	}
	r6, e := parseRoutes(routeFixture(t, 6), 6)
	if e != nil || len(r6) != 14 || r6[11].DestinationZone != "lo0" || r6[11].Destination != "ff01::/32" {
		t.Fatalf("IPv6: %+v %v", r6, e)
	}
}
func TestAliasesAndLongIPv6ArePreserved(t *testing.T) {
	b := []byte("vlan42: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> rdomain 2 mtu 1500\n\tindex 9 priority 0 llprio 3\n\tinet 192.0.2.1 netmask 0xffffff00\n\tinet 192.0.2.2 netmask 0xffffffff\n\tinet6 2001:db8:ffff:ffff:ffff:ffff:ffff:ffff prefixlen 128\n")
	ifs, e := parseInterfaces(b)
	if e != nil || len(ifs[0].Addresses) != 3 || ifs[0].RoutingDomain != 2 || ifs[0].Addresses[1].PrefixLength != 32 {
		t.Fatalf("alias loss: %+v %v", ifs, e)
	}
	data := "Routing tables\n\nInternet6:\nDestination Gateway Flags Refs Use Mtu Prio Iface\n2001:db8:ffff:ffff:ffff:ffff:ffff:ffff fe80::2%vlan42 UGH 0 18446744073709551615 1500L 4 vlan42\n"
	r, e := parseRoutes([]byte(data), 6)
	if e != nil || len(r) != 1 || (r[0].MTULocked == nil || !*r[0].MTULocked) || r[0].Uses != ^uint64(0) {
		t.Fatalf("long address/counter width: %+v %v", r, e)
	}
}
func TestRoutesRetainMultipathAndEmptyTable(t *testing.T) {
	header := "Routing tables\n\nInternet:\nDestination Gateway Flags Refs Use Mtu Prio Iface\n"
	r, e := parseRoutes([]byte(header+"default 192.0.2.1 UGS 0 0 - 8 em0\ndefault 192.0.2.2 UGSP 0 0 - 8 em1\n192.0.2/24 link#1 UCn 0 0 - 4 em0\n"), 4)
	if e != nil || len(r) != 3 || r[0].Destination != "0.0.0.0/0" || r[1].Gateway != "192.0.2.2" || r[2].Gateway != "link#1" {
		t.Fatalf("route distinctions: %+v %v", r, e)
	}
	for _, data := range []string{"Routing tables\n", header} {
		r, e := parseRoutes([]byte(data), 4)
		if e != nil || r == nil || len(r) != 0 {
			t.Fatal("empty table must be explicit ready empty", r, e)
		}
	}
}
func TestRejectMalformedNativeFormats(t *testing.T) {
	ifs := string(fixture(t, "ifconfig-a.txt"))
	counts := string(fixture(t, "netstat-inb.txt"))
	routes := string(routeFixture(t, 4))
	cases := []struct {
		name  string
		data  string
		parse func([]byte) error
	}{
		{"missing-index", strings.ReplaceAll(ifs, "index 3", "bogus 3"), func(b []byte) error { _, e := parseInterfaces(b); return e }},
		{"duplicate-index", strings.ReplaceAll(ifs, "index 1", "index 3"), func(b []byte) error { _, e := parseInterfaces(b); return e }},
		{"noncontiguous-mask", strings.ReplaceAll(ifs, "0xffffff00", "0xff00ff00"), func(b []byte) error { _, e := parseInterfaces(b); return e }},
		{"bad-prefix", strings.ReplaceAll(ifs, "prefixlen 64", "prefixlen 129"), func(b []byte) error { _, e := parseInterfaces(b); return e }},
		{"duplicate-address", ifs + "\tinet 192.0.2.1 netmask 0xffffff00\n\tinet 192.0.2.1 netmask 0xffffff00\n", func(b []byte) error { _, e := parseInterfaces(b); return e }},
		{"counter-overflow", strings.ReplaceAll(counts, "4508616", "18446744073709551616"), func(b []byte) error { _, e := parseCounters(b); return e }},
		{"negative-counter", strings.ReplaceAll(counts, "4508616", "-1"), func(b []byte) error { _, e := parseCounters(b); return e }},
		{"duplicate-link", counts + "vio0 1500 <Link> 0 0\n", func(b []byte) error { _, e := parseCounters(b); return e }},
		{"address-without-link", "Name Mtu Network Address Ibytes Obytes\nem0 1500 192.0.2 192.0.2.1 0 0\n", func(b []byte) error { _, e := parseCounters(b); return e }},
		{"unknown-header", strings.ReplaceAll(routes, "Iface", "Device"), func(b []byte) error { _, e := parseRoutes(b, 4); return e }},
		{"wrong-family", strings.ReplaceAll(routes, "Internet:", "Internet6:"), func(b []byte) error { _, e := parseRoutes(b, 4); return e }},
		{"symbolic-gateway", strings.ReplaceAll(routes, "127.0.0.1", "example.invalid"), func(b []byte) error { _, e := parseRoutes(b, 4); return e }},
		{"unknown-flags", strings.ReplaceAll(routes, "URS", "UZS"), func(b []byte) error { _, e := parseRoutes(b, 4); return e }},
		{"misaligned-prefix", strings.ReplaceAll(routes, "224/4", "225/4"), func(b []byte) error { _, e := parseRoutes(b, 4); return e }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !errors.Is(tc.parse([]byte(tc.data)), errMalformed) {
				t.Fatal("malformed facts accepted")
			}
		})
	}
	for _, bad := range [][]byte{nil, []byte("truncated"), []byte("bad\x00\n"), []byte("bad\xff\n"), []byte("bad\r\n")} {
		if _, e := lines(bad); !errors.Is(e, errMalformed) {
			t.Fatal("text envelope accepted", e)
		}
	}
	if _, e := parseOS([]byte("kern.ostype=OpenBSD\nkern.osrelease=7.8\nhw.machine=amd64\n")); !errors.Is(e, errUnsupported) {
		t.Fatal("unsupported release conflated", e)
	}
}
func TestListAndTextLimitsRejectWholeSection(t *testing.T) {
	var b strings.Builder
	for i := 0; i <= maxInterfaces; i++ {
		fmt.Fprintf(&b, "em%d: flags=0<>\n\tindex %d\n", i, i+1)
	}
	if r, e := parseInterfaces([]byte(b.String())); r != nil || !errors.Is(e, errLimit) {
		t.Fatal("interface cap", r, e)
	}
	b.Reset()
	b.WriteString("em0: flags=0<>\n\tindex 1\n")
	for i := 0; i <= maxAddresses; i++ {
		fmt.Fprintf(&b, "\tinet6 2001:db8::%x prefixlen 64\n", i)
	}
	if r, e := parseInterfaces([]byte(b.String())); r != nil || !errors.Is(e, errLimit) {
		t.Fatal("address cap", e)
	}
	b.Reset()
	b.WriteString("Routing tables\nInternet:\nDestination Gateway Flags Refs Use Mtu Prio Iface\n")
	for i := 0; i <= maxRoutes; i++ {
		fmt.Fprintf(&b, "198.51.%d.%d 192.0.2.1 UH 0 0 - 8 em0\n", i/256, i%256)
	}
	if r, e := parseRoutes([]byte(b.String()), 4); r != nil || !errors.Is(e, errLimit) {
		t.Fatal("route cap", e)
	}
	for _, data := range [][]byte{[]byte(strings.Repeat("x", maxOutput+1)), []byte(strings.Repeat("x", maxLine+1) + "\n"), []byte(strings.Repeat("\n", maxLines+1))} {
		if _, e := lines(data); !errors.Is(e, errLimit) {
			t.Fatal("text cap", e)
		}
	}
}
func FuzzNativeParsers(f *testing.F) {
	f.Add(byte(0), fixture(f, "os.txt"))
	f.Add(byte(1), fixture(f, "ifconfig-a.txt"))
	f.Add(byte(2), fixture(f, "netstat-inb.txt"))
	f.Add(byte(3), routeFixture(f, 4))
	f.Add(byte(4), routeFixture(f, 6))
	f.Fuzz(func(t *testing.T, kind byte, b []byte) {
		switch kind % 5 {
		case 0:
			_, _ = parseOS(b)
		case 1:
			r, e := parseInterfaces(b)
			if e == nil && (len(r) > maxInterfaces || len(r) == 0) {
				t.Fatal("unbounded interface list")
			}
		case 2:
			r, e := parseCounters(b)
			if e == nil && len(r) > maxInterfaces {
				t.Fatal("unbounded counter list")
			}
		default:
			family := 4
			if kind%5 == 4 {
				family = 6
			}
			r, e := parseRoutes(b, family)
			if e == nil && len(r) > maxRoutes {
				t.Fatal("unbounded route list")
			}
		}
	})
}

// The base utility remains an independent native identity oracle.
var osRead = command{"/sbin/sysctl", []string{"kern.ostype", "kern.osrelease", "hw.machine"}}
var errUnsupported = errors.New("unsupported native inventory profile")

func parseOS(data []byte) (OS, error) {
	ls, err := lines(data)
	if err != nil {
		return OS{}, err
	}
	if len(ls) != 3 {
		return OS{}, errMalformed
	}
	keys := []string{"kern.ostype=", "kern.osrelease=", "hw.machine="}
	values := make([]string, 3)
	for i, key := range keys {
		if !strings.HasPrefix(ls[i], key) {
			return OS{}, errMalformed
		}
		values[i] = strings.TrimPrefix(ls[i], key)
	}
	if values[0] != "OpenBSD" || (values[1] != "7.9" && values[1] != "8.0") || values[2] != "amd64" {
		return OS{}, errUnsupported
	}
	return OS{values[0], values[1], values[2]}, nil
}
