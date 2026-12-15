// SPDX-License-Identifier: BSD-3-Clause
package gateway

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDraft(t *testing.T) {
	d := Defaults()
	data, _ := json.Marshal(d)
	r, err := Review(data)
	if err != nil || len(r.Errors) != 0 || len(r.Zones) != 2 || r.Zones[1].DNS != "192.168.60.1" || r.Zones[0].Pool != "192.168.50.100–192.168.50.199" {
		t.Fatal(r, err)
	}
	for _, bad := range []string{"{}", string(data) + "{}", strings.Replace(string(data), "{", `{"lan":"em3",`, 1), strings.Replace(string(data), `"em0"`, "null", 1), strings.Repeat(" ", Limit+1)} {
		if _, err := Review([]byte(bad)); err == nil {
			t.Fatal("accepted malformed draft")
		}
	}
}

func TestConflicts(t *testing.T) {
	for _, tt := range []struct{ key, value string }{
		{"dmz", "em1"}, {"lan", "lo0"}, {"wan_addr", "192.168.50.20/24"}, {"routes", "192.168.60.128/25"}, {"vpn", "192.168.50.0/23"},
		{"lan_addr", "192.168.60.1/24"}, {"lan_addr", "10.1.0.0/24"}, {"dmz_addr", "192.168.60.255/24"},
		{"lan_pool", "192.168.50.1-192.168.50.3"}, {"lan_pool", "192.168.50.110-192.168.50.102"},
		{"lan_fixed", "192.168.60.102"}, {"lan_fixed", "192.168.50.1"}, {"wan_mode", "static"},
		{"forwarders", "8.8.8.8"}, {"delegation", "2001:db8:1::/64"}, {"dmz_mode", "tagged"}, {"lan_dmz", "permit-any"}, {"lease", "-10"},
	} {
		d := Defaults()
		d[tt.key] = tt.value
		data, _ := json.Marshal(d)
		r, e := Review(data)
		if e != nil || len(r.Errors) == 0 || len(r.Zones) != 0 || len(r.Access) != 0 {
			t.Errorf("%s=%s returned partial or successful report %+v %v", tt.key, tt.value, r, e)
		}
	}
}

func TestComposedReview(t *testing.T) {
	d := Defaults()
	d["wan_addr"] = "192.168.1.23/24"
	d["dmz_mode"] = "tagged"
	d["tag"] = "41"
	d["lan_addr"] = "10.1.2.1/24"
	d["lan_fixed"] = "10.1.2.100,10.1.2.104=02:00:00:00:00:02,10.1.2.199"
	d["dns"] = "forward"
	d["forwarders"] = "10.1.2.100"
	d["delegation"] = "2001:db8:1::/63"
	d["lan_dmz"] = "deny"
	data, _ := json.Marshal(d)
	r, e := Review(data)
	if e != nil || len(r.Errors) != 0 || len(r.Zones) != 2 {
		t.Fatal(r, e)
	}
	a, b := r.Zones[0], r.Zones[1]
	if a.Pool != "10.1.2.101–10.1.2.103, 10.1.2.105–10.1.2.198" || a.DNS != a.Gateway || a.NTP != a.Gateway || a.IPv6 != "2001:db8:1::/64" || b.IPv6 != "2001:db8:1:1::/64" || b.Interface != "em1 · VLAN 41" || !strings.Contains(r.Resolver, "No fallback") || !strings.HasPrefix(r.Access[3].Decision, "Deny") {
		t.Fatal(r)
	}
	d["forwarders"] = a.DNS
	data, _ = json.Marshal(d)
	r, _ = Review(data)
	if r.Errors["forwarders"] == "" {
		t.Fatal("self forwarding")
	}
}
func TestTwoPortStatic(t *testing.T) {
	d := Defaults()
	d["dmz_mode"] = "off"
	d["wan_mode"] = "static"
	d["wan_addr"] = "10.0.1.8/24"
	d["next_hop"] = "10.0.1.1"
	d["lan_addr"] = "192.168.1.1/30"
	d["delegation"] = "2001:db8::/64"
	data, _ := json.Marshal(d)
	r, e := Review(data)
	if e != nil || len(r.Errors) != 0 || len(r.Zones) != 1 || r.Zones[0].Pool != "192.168.1.2" || len(r.Access) != 3 {
		t.Fatal(r, e)
	}
	d["lan_fixed"] = "192.168.1.2"
	data, _ = json.Marshal(d)
	r, _ = Review(data)
	if r.Errors["lan_pool"] == "" {
		t.Fatal("empty pool")
	}
}

func TestForwarderMustNotBeLeased(t *testing.T) {
	d := Defaults()
	d["dns"] = "forward"
	d["forwarders"] = "192.168.50.155"
	raw, _ := json.Marshal(d)
	r, _ := Review(raw)
	if r.Errors["lan_fixed"] == "" || len(r.Zones) > 0 {
		t.Fatal(r)
	}
	d["lan_fixed"] = d["forwarders"]
	raw, _ = json.Marshal(d)
	r, _ = Review(raw)
	if len(r.Errors) > 0 || len(r.Zones) != 2 || strings.Contains(r.Zones[0].Pool, d["forwarders"]) {
		t.Fatal(r)
	}
}
func TestPreventDuplicateReservationAndIPv6Overlap(t *testing.T) {
	d := Defaults()
	d["lan_fixed"] = "192.168.50.7=02:00:00:00:00:04"
	d["dmz_fixed"] = "192.168.60.8=02:00:00:00:00:04"
	d["vpn"] = "2001:db8:1:3::/64"
	d["delegation"] = "2001:db8:1::/56"
	raw, _ := json.Marshal(d)
	r, _ := Review(raw)
	if r.Errors["dmz_fixed"] == "" || r.Errors["vpn"] == "" || len(r.Access) != 0 {
		t.Fatal(r)
	}
}
