// SPDX-License-Identifier: BSD-3-Clause
package gateway

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

type reservation struct {
	address  netip.Addr
	hardware string
}
type span struct{ first, last netip.Addr }
type scope struct {
	fixed  []reservation
	ranges []span
}

// Link describes an assignment, never a shell fragment or operator-supplied path.
type Link struct {
	Name   string `json:"name"`
	Parent string `json:"parent,omitempty"`
	Tag    int    `json:"tag,omitempty"`
	IPv4   string `json:"ipv4"`
	IPv6   string `json:"ipv6,omitempty"`
}

// Bundle contains generated inputs for an owner that has separately proved
// interface ownership and policy readiness. Empty RAD means stop advertising.
type Bundle struct {
	Version  int    `json:"version"`
	ID       string `json:"id"`
	WAN      Link   `json:"wan"`
	NextHop  string `json:"next_hop,omitempty"`
	Internal []Link `json:"internal"`
	DHCPD    string `json:"dhcpd_conf"`
	Unbound  string `json:"unbound_conf"`
	NTPD     string `json:"ntpd_conf"`
	RAD      string `json:"rad_conf"`
}

var ErrInvalid = errors.New("gateway conflicts: run gateway review before compiling")

// Compile takes only the strict input draft. Never consume human-readable
// review text as service configuration or interpolate unvalidated fields.
func Compile(raw []byte) (Bundle, error) {
	var scopes []scope
	r, err := review(raw, &scopes)
	if err != nil {
		return Bundle{}, err
	}
	if len(r.Errors) > 0 {
		return Bundle{}, ErrInvalid
	}
	d := r.Draft
	b := Bundle{Version: 1, WAN: Link{Name: d["wan"], IPv4: d["wan_addr"]}, NextHop: d["next_hop"]}
	if d["wan_mode"] == "dhcp" {
		b.WAN.IPv4 = "dhcp"
	}
	var dhcp, dns, ntp, rad strings.Builder
	lease, _ := strconv.Atoi(d["lease"])
	fmt.Fprintf(&dhcp, "default-lease-time %d;\nmax-lease-time %d;\n", lease*3600, lease*3600)
	dns.WriteString("server:\n  auto-trust-anchor-file: \"/var/unbound/db/root.key\"\n  access-control: 0.0.0.0/0 refuse\n  access-control: ::/0 refuse\n")
	ntp.WriteString("servers pool.ntp.org\n")
	for i, pool := range scopes {
		role := []string{"lan", "dmz"}[i]
		p, _ := subnet(d[role+"_addr"])
		link := Link{Name: d[role], IPv4: p.String()}
		if role == "dmz" && d["dmz_mode"] == "tagged" {
			link.Name = "vlan" + d["tag"]
			link.Parent = d["lan"]
			link.Tag, _ = strconv.Atoi(d["tag"])
		}
		prefix := p.Masked()
		mask := net.IP(net.CIDRMask(p.Bits(), 32))
		fmt.Fprintf(&dhcp, "subnet %s netmask %s {\n  option routers %s;\n  option domain-name-servers %s;\n  option ntp-servers %s;\n", prefix.Addr(), mask, p.Addr(), p.Addr(), p.Addr())
		for _, s := range pool.ranges {
			fmt.Fprintf(&dhcp, "  range %s", s.first)
			if s.last != s.first {
				fmt.Fprintf(&dhcp, " %s", s.last)
			}
			dhcp.WriteString(";\n")
		}
		dhcp.WriteString("}\n")
		for j, h := range pool.fixed {
			fmt.Fprintf(&dhcp, "host %s%d { hardware ethernet %s; fixed-address %s; }\n", role, j, h.hardware, h.address)
		}
		listener := func(p netip.Prefix) {
			fmt.Fprintf(&dns, "  interface: %s\n  access-control: %s allow\n", p.Addr(), p.Masked())
			fmt.Fprintf(&ntp, "listen on %s\n", p.Addr())
		}
		listener(p)
		if d["delegation"] != "" {
			network := internalPrefix(netip.MustParsePrefix(d["delegation"]), i)
			router := network.Addr().Next()
			v6 := netip.PrefixFrom(router, 64)
			link.IPv6 = v6.String()
			listener(v6)
			fmt.Fprintf(&rad, "interface %s {\n  prefix %s\n  dns { nameserver %s }\n}\n", link.Name, network, router)
		}
		b.Internal = append(b.Internal, link)
	}
	if d["dns"] == "forward" {
		dns.WriteString("forward-zone:\n  name: \".\"\n  forward-first: no\n")
		for _, a := range entries(d["forwarders"]) {
			fmt.Fprintf(&dns, "  forward-addr: %s\n", netip.MustParseAddr(a))
		}
	}
	b.DHCPD, b.Unbound, b.NTPD, b.RAD = dhcp.String(), dns.String(), ntp.String(), rad.String()
	// Bind policy choices and supplied conflicts even when service bytes match.
	b.ID = digest(struct {
		Draft  Draft
		Output Bundle
	}{d, b})
	return b, nil
}

func internalPrefix(p netip.Prefix, i int) netip.Prefix {
	b := p.Addr().As16()
	b[7] |= byte(i)
	return netip.PrefixFrom(netip.AddrFrom16(b), 64)
}

func digest(v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("%x", sha256.Sum256(data))
}
