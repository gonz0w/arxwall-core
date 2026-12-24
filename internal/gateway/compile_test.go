// SPDX-License-Identifier: BSD-3-Clause
package gateway

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestServiceConfiguration(t *testing.T) {
	d := Defaults()
	d["lease"] = "2"
	d["lan_fixed"] = "192.168.50.101,192.168.50.103=0200.0000.0010"
	d["dns"] = "forward"
	d["forwarders"] = "192.168.50.101"
	d["delegation"] = "2001:db8:10::/63"
	d["dmz_mode"] = "tagged"
	d["tag"] = "22"
	data, _ := json.Marshal(d)
	b, err := Compile(data)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"default-lease-time 7200;", "range 192.168.50.100;", "range 192.168.50.102;", "range 192.168.50.104 192.168.50.199;", "hardware ethernet 02:00:00:00:00:10; fixed-address 192.168.50.103;", "option ntp-servers 192.168.60.1;", "option domain-name-servers 192.168.60.1;"} {
		if !strings.Contains(b.DHCPD, s) {
			t.Errorf("missing %q", s)
		}
	}
	if b.Internal[1].Name != "vlan22" || b.Internal[1].Parent != "em1" || b.Internal[1].IPv6 != "2001:db8:10:1::1/64" || !strings.Contains(b.RAD, "interface vlan22") || !strings.Contains(b.RAD, "nameserver 2001:db8:10:1::1") {
		t.Fatal(b)
	}
	if !strings.Contains(b.Unbound, "forward-first: no\n  forward-addr: 192.168.50.101") || strings.Count(b.Unbound, "interface: ") != 4 || strings.Contains(b.RAD, "em0") || !strings.Contains(b.Unbound, "auto-trust-anchor-file") {
		t.Fatal(b.Unbound)
	}
	d["wan"] = "vlan22"
	data, _ = json.Marshal(d)
	if v, e := Compile(data); e == nil || v.ID != "" {
		t.Fatal("colliding VLAN")
	}
}

func TestBundleIdentityAndIsolation(t *testing.T) {
	d := Defaults()
	d["dmz_mode"] = "off"
	d["dmz"] = "unused; bad"
	data, _ := json.Marshal(d)
	b, e := Compile(data)
	if e != nil || len(b.Internal) != 1 || b.RAD != "" || strings.Contains(b.Unbound, "forward-zone") || strings.Contains(b.DHCPD, "192.168.60.") || strings.Contains(b.NTPD, "*") {
		t.Fatal(b, e)
	}
	other, _ := Compile(append(data, '\n'))
	if other.ID != b.ID {
		t.Fatal("unstable digest")
	}
	d["lan_dmz"] = "deny"
	data, _ = json.Marshal(d)
	other, _ = Compile(data)
	if other.ID == b.ID {
		t.Fatal("policy not bound")
	}
	d["lan_addr"] = "invalid"
	data, _ = json.Marshal(d)
	if v, e := Compile(data); e == nil || v.DHCPD != "" {
		t.Fatal(v)
	}
}
