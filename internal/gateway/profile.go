// SPDX-License-Identifier: BSD-3-Clause
// Package gateway reviews supplied gateway drafts without inspecting the host.
package gateway

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const Limit = 8192

var ErrDraft = errors.New("expected one complete gateway v1 draft with unique string fields")

type Draft map[string]string

func Defaults() Draft {
	return Draft{
		"version": "1", "wan": "em0", "wan_mode": "dhcp", "wan_addr": "", "next_hop": "",
		"lan": "em1", "lan_addr": "192.168.50.1/24", "lan_pool": "", "lan_fixed": "",
		"dmz_mode": "physical", "dmz": "em2", "tag": "", "dmz_addr": "192.168.60.1/24", "dmz_pool": "", "dmz_fixed": "",
		"lease": "12", "dns": "local", "forwarders": "", "routes": "", "vpn": "", "delegation": "",
		"lan_dmz": "allow", "dmz_web": "web",
	}
}

type Zone struct {
	Name      string `json:"name"`
	Interface string `json:"interface"`
	Network   string `json:"network"`
	Gateway   string `json:"gateway"`
	Pool      string `json:"pool"`
	DNS       string `json:"dns"`
	NTP       string `json:"ntp"`
	IPv6      string `json:"ipv6"`
	Fixed     string `json:"fixed"`
}
type Rule struct {
	From     string `json:"from"`
	To       string `json:"to"`
	Decision string `json:"decision"`
}
type Result struct {
	Version  int               `json:"version"`
	Draft    Draft             `json:"draft"`
	Errors   map[string]string `json:"errors"`
	Notes    []string          `json:"notes"`
	Zones    []Zone            `json:"zones"`
	Access   []Rule            `json:"access"`
	Resolver string            `json:"resolver"`
	NAT      string            `json:"nat"`
	Uplink   string            `json:"uplink"`
}

func decode(data []byte) (Draft, error) {
	if len(data) > Limit {
		return nil, ErrDraft
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, e := dec.Token(); e != nil || tok != json.Delim('{') {
		return nil, ErrDraft
	}
	left := Defaults()
	d := Draft{}
	for dec.More() {
		key, e := dec.Token()
		k, ok := key.(string)
		if _, known := left[k]; e != nil || !ok || !known {
			return nil, ErrDraft
		}
		tok, e := dec.Token()
		v, ok := tok.(string)
		if e != nil || !ok || len(v) > 512 || strings.IndexFunc(v, func(r rune) bool { return r < 32 || r > 126 }) != -1 {
			return nil, ErrDraft
		}
		d[k] = v
		delete(left, k)
	}
	if tok, e := dec.Token(); e != nil || tok != json.Delim('}') || len(left) != 0 || d["version"] != "1" {
		return nil, ErrDraft
	}
	if _, e := dec.Token(); e != io.EOF {
		return nil, ErrDraft
	}
	return d, nil
}

var iface = regexp.MustCompile(`^[a-z][a-z0-9]{0,13}[0-9]$`)

func number(s string, min, max int) bool {
	n, e := strconv.Atoi(s)
	return e == nil && strconv.Itoa(n) == s && n >= min && n <= max
}
func address(a netip.Addr) bool {
	return a.Is4() && a.IsGlobalUnicast() && a.As4()[0] > 0 && a.As4()[0] < 224
}
func offset(p netip.Prefix, n uint32) netip.Addr {
	b := p.Masked().Addr().As4()
	binary.BigEndian.PutUint32(b[:], binary.BigEndian.Uint32(b[:])+n)
	return netip.AddrFrom4(b)
}
func host(p netip.Prefix, a netip.Addr) bool {
	return address(a) && p.Contains(a) && a != p.Masked().Addr() && a != offset(p, (1<<(32-p.Bits()))-1)
}
func subnet(s string) (netip.Prefix, bool) {
	p, e := netip.ParsePrefix(s)
	return p, e == nil && p.Addr().Is4() && p.Bits() >= 8 && p.Bits() <= 30 && host(p, p.Addr())
}
func entries(s string) []string {
	if s == "" {
		return nil
	}
	v := strings.Split(s, ",")
	for i := range v {
		v[i] = strings.TrimSpace(v[i])
	}
	return v
}

func Review(data []byte) (Result, error) {
	return review(data, nil)
}

func review(data []byte, scopes *[]scope) (Result, error) {
	d, err := decode(data)
	if err != nil {
		return Result{}, err
	}
	r := Result{Version: 1, Draft: d, Errors: map[string]string{}}
	bad := r.Errors
	for k, options := range map[string]string{"wan_mode": "dhcp static", "dmz_mode": "physical tagged off", "lan_dmz": "allow deny", "dmz_web": "web deny", "dns": "local forward"} {
		valid := false
		for _, opt := range strings.Fields(options) {
			if d[k] == opt {
				valid = true
			}
		}
		if !valid {
			bad[k] = "Choose a listed option."
		}
	}
	for _, k := range []string{"wan", "lan"} {
		if !iface.MatchString(d[k]) || strings.HasPrefix(d[k], "lo") {
			bad[k] = "Enter an interface name such as em0."
		}
	}
	if d["lan"] == d["wan"] {
		bad["lan"] = "Choose a different interface from WAN."
	}
	switch d["dmz_mode"] {
	case "physical":
		if !iface.MatchString(d["dmz"]) || strings.HasPrefix(d["dmz"], "lo") || d["dmz"] == d["lan"] || d["dmz"] == d["wan"] {
			bad["dmz"] = "Choose a third interface, a tagged LAN or no DMZ."
		}
	case "tagged":
		if !number(d["tag"], 1, 4094) {
			bad["tag"] = "Enter the LAN switch VLAN tag from 1 to 4094."
		} else if name := "vlan" + d["tag"]; name == d["wan"] || name == d["lan"] {
			bad["tag"] = "The generated VLAN interface conflicts with WAN or LAN."
		}
		r.Notes = append(r.Notes, "Verify the tagged LAN switch port and VLAN connectivity before relying on DMZ isolation.")
	case "off":
		r.Notes = append(r.Notes, "Only WAN and LAN are included. A DMZ needs a separate interface or a tagged switch port.")
	}
	if d["dmz_mode"] == "physical" && d["tag"] != "" {
		bad["tag"] = "Clear the tag or select a tagged DMZ."
	}
	if !number(d["lease"], 1, 168) {
		bad["lease"] = "Choose a lease of 1 to 168 whole hours."
	}
	networks := map[string]netip.Prefix{}
	macs := map[string]bool{}
	for _, name := range []string{"wan", "lan", "dmz"} {
		if name == "dmz" && d["dmz_mode"] == "off" {
			continue
		}
		key := name + "_addr"
		if name == "wan" && d["wan_mode"] == "dhcp" && d[key] == "" {
			r.Notes = append(r.Notes, "WAN lease unknown. Check the leased network for overlap before use.")
			continue
		}
		p, ok := subnet(d[key])
		if !ok {
			bad[key] = "Enter a usable IPv4 host and prefix from /8 to /30."
			continue
		}
		for _, prev := range []string{"wan", "lan"} {
			if other, ok := networks[prev]; ok && p.Overlaps(other) {
				bad[key] = "Choose a network outside " + strings.ToUpper(prev) + " " + other.Masked().String() + "."
			}
		}
		networks[name] = p
		if name == "wan" {
			continue
		}
		var pool scope
		r.Zones = append(r.Zones, zone(d, name, p, macs, bad, &pool))
		if scopes != nil {
			*scopes = append(*scopes, pool)
		}
	}
	wan := networks["wan"]
	r.Uplink = d["wan"] + " · DHCP"
	if d["wan_addr"] != "" {
		r.Uplink += " · " + d["wan_addr"]
	}
	if d["wan_mode"] == "static" {
		hop, e := netip.ParseAddr(d["next_hop"])
		if e != nil || !wan.IsValid() || !host(wan, hop) || hop == wan.Addr() {
			bad["next_hop"] = "Use a different host on the static WAN subnet."
		}
		r.Uplink = d["wan"] + " · " + d["wan_addr"] + " via " + d["next_hop"]
	} else if d["next_hop"] != "" {
		bad["next_hop"] = "Clear the next hop for DHCP."
	}
	for _, key := range []string{"routes", "vpn"} {
		for _, v := range entries(d[key]) {
			p, e := netip.ParsePrefix(v)
			if e != nil || p != p.Masked() || p.Bits() == 0 || p.Addr().Is4In6() {
				bad[key] = "Enter network prefixes without host bits. Omit the default route."
				break
			}
			for _, name := range []string{"lan", "dmz", "wan"} {
				if other, ok := networks[name]; ok && p.Overlaps(other) {
					bad[key] = v + " overlaps " + strings.ToUpper(name) + "."
				}
			}
		}
	}
	resolver(d, networks, &r)
	delegated(d, &r)
	if len(bad) > 0 {
		return Result{Version: 1, Draft: d, Errors: bad}, nil
	}
	r.Notes = append(r.Notes, "Check physical ports and current routes on the appliance. This draft uses only the supplied information.")
	r.NAT = "IPv4 source NAT on " + d["wan"] + " for permitted outbound traffic. No port forwards or NAT66."
	r.Access = []Rule{
		{"WAN", "Gateway and internal networks", "Deny unsolicited access"},
		{"LAN", "Gateway", "Allow DHCP, DNS, time and authenticated HTTPS administration"},
		{"LAN", "Internet", "Allow initiated traffic"},
	}
	if len(r.Zones) == 2 {
		cross, web := "Deny new connections", "Deny new connections"
		if d["lan_dmz"] == "allow" {
			cross = "Allow initiated traffic"
		}
		if d["dmz_web"] == "web" {
			web = "Allow TCP 80 and 443 to public destinations only"
		}
		r.Access = append(r.Access, Rule{"LAN", "DMZ", cross}, Rule{"DMZ", "LAN and protected networks", "Deny new connections"}, Rule{"DMZ", "Gateway", "Allow DHCP, DNS and time only. Deny administration"}, Rule{"DMZ", "Internet", web})
	}
	return r, nil
}

func zone(d Draft, name string, p netip.Prefix, macs map[string]bool, bad map[string]string, pool *scope) Zone {
	addr := p.Addr()
	z := Zone{Name: strings.ToUpper(name), Interface: d[name], Network: p.Masked().String(), Gateway: addr.String(), DNS: addr.String(), NTP: addr.String(), IPv6: "Off", Fixed: d[name+"_fixed"]}
	if name == "dmz" && d["dmz_mode"] == "tagged" {
		z.Interface = d["lan"] + " · VLAN " + d["tag"]
	}
	first, last := offset(p, 100), offset(p, 199)
	if p.Bits() > 24 {
		first, last = offset(p, 1), offset(p, (1<<(32-p.Bits()))-2)
	}
	key := name + "_pool"
	if d[key] != "" {
		a, b, _ := strings.Cut(d[key], "-")
		first, _ = netip.ParseAddr(strings.TrimSpace(a))
		last, _ = netip.ParseAddr(strings.TrimSpace(b))
		if addr.Compare(first) >= 0 && addr.Compare(last) <= 0 {
			bad[key] = "Keep the gateway out of the custom pool."
		}
	}
	if !host(p, first) || !host(p, last) || first.Compare(last) > 0 {
		bad[key] = "Enter an ordered host range inside " + z.Network + "."
		return z
	}
	fixed := name + "_fixed"
	skip := []netip.Addr{addr}
	used := map[netip.Addr]bool{addr: true}
	for _, v := range entries(d[fixed]) {
		ip, mac, reserved := strings.Cut(v, "=")
		a, e := netip.ParseAddr(ip)
		if e != nil || !host(p, a) || used[a] {
			bad[fixed] = "Use distinct hosts in " + z.Network + " other than the gateway."
			return z
		}
		if reserved {
			hw, e := net.ParseMAC(mac)
			if e != nil || len(hw) != 6 || hw[0]&1 != 0 || hw.String() == "00:00:00:00:00:00" || macs[hw.String()] {
				bad[fixed] = "Use a unique unicast MAC for each reservation."
				return z
			}
			macs[hw.String()] = true
			pool.fixed = append(pool.fixed, reservation{a, hw.String()})
		}
		skip = append(skip, a)
		used[a] = true
	}
	// A DNS host inside a dynamic pool must have an explicit exclusion
	// or reservation so its address cannot be leased to another client.
	if d["dns"] == "forward" {
		for _, v := range entries(d["forwarders"]) {
			a, err := netip.ParseAddr(v)
			if err == nil && !a.Less(first) && !last.Less(a) && !used[a] {
				bad[fixed] = "Exclude or reserve the DNS forwarder " + a.String() + " inside this pool."
			}
		}
	}
	sort.Slice(skip, func(i, j int) bool { return skip[i].Less(skip[j]) })
	var spans []string
	add := func(a, b netip.Addr) {
		pool.ranges = append(pool.ranges, span{a, b})
		if a == b {
			spans = append(spans, a.String())
		} else {
			spans = append(spans, a.String()+"–"+b.String())
		}
	}
	for _, a := range skip {
		if a.Less(first) || last.Less(a) {
			continue
		}
		if first.Less(a) {
			add(first, a.Prev())
		}
		first = a.Next()
	}
	if !last.Less(first) {
		add(first, last)
	}
	if len(spans) == 0 {
		bad[key] = "Leave at least one free address in the DHCP pool."
	}
	z.Pool = strings.Join(spans, ", ")
	return z
}

func resolver(d Draft, networks map[string]netip.Prefix, r *Result) {
	r.Resolver = "Local validating DNS cache with DNSSEC"
	servers := entries(d["forwarders"])
	if d["dns"] != "forward" {
		if len(servers) > 0 {
			r.Errors["forwarders"] = "Clear the forwarders or choose external DNS."
		}
		return
	}
	seen := map[netip.Addr]bool{}
	if len(servers) < 1 || len(servers) > 2 {
		r.Errors["forwarders"] = "Enter one or two IPv4 addresses."
		return
	}
	for _, item := range servers {
		a, e := netip.ParseAddr(item)
		if e != nil || !address(a) || seen[a] {
			r.Errors["forwarders"] = "Use distinct unicast IPv4 addresses."
			return
		}
		seen[a] = true
		for _, p := range networks {
			if a == p.Addr() || p.Contains(a) && !host(p, a) {
				r.Errors["forwarders"] = "Use a DNS host other than a gateway, network or broadcast address."
				return
			}
		}
	}
	r.Resolver = "Forward only to " + strings.Join(servers, ", ") + ". No fallback."
	r.Notes = append(r.Notes, "Verify that the external resolver never forwards back to this gateway.")
}

func delegated(d Draft, r *Result) {
	if d["delegation"] == "" {
		r.Notes = append(r.Notes, "IPv6 transit and downstream advertisements are off without a delegated prefix.")
		return
	}
	p, e := netip.ParsePrefix(d["delegation"])
	bound := 63
	if d["dmz_mode"] == "off" {
		bound = 64
	}
	if e != nil || !p.Addr().Is6() || p.Addr().Is4In6() || p.Addr().As16()[0]>>5 != 1 || p != p.Masked() || p.Bits() < 32 || p.Bits() > bound {
		r.Errors["delegation"] = "Supply an aligned global IPv6 delegation from /32 to /" + strconv.Itoa(bound) + " with a /64 per internal network."
		return
	}
	for _, key := range []string{"routes", "vpn"} {
		for _, v := range entries(d[key]) {
			if other, e := netip.ParsePrefix(v); e == nil && p.Overlaps(other) {
				r.Errors[key] = "This network overlaps the IPv6 delegation."
			}
		}
	}
	for i := range r.Zones {
		r.Zones[i].IPv6 = internalPrefix(p, i).String()
	}
	r.Notes = append(r.Notes, "Verify ISP delegation, router advertisements and IPv6 control traffic before enabling transit.")
}
