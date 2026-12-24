// SPDX-License-Identifier: BSD-3-Clause
package policy

import (
	"net/netip"
	"slices"
	"strconv"

	"github.com/gonz0w/arxwall-core/internal/gateway"
)

// A service policy is explicit. A legacy zone named LAN (or any other
// ordinary policy) never enables DHCP, DNS or router advertisements.
const serviceProfile = "openbsd-8.0-gateway-services-v1"

const managedProfile = "openbsd-8.0-managed-static-v1"

func servicePolicy(model map[string]any) bool {
	profile := text(model["profile"])
	return profile == serviceProfile || profile == managedProfile
}

func policyObject(v any) (map[string]any, bool) {
	fields := []string{"version", "profile", "zones", "services", "rules", "translations", "management_path"}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, false
	}
	switch text(m["profile"]) {
	case serviceProfile, managedProfile:
		fields = append(fields, "gateway_services")
	case "openbsd-7.9-routed-static-v1":
	default:
		return nil, false
	}
	return object(v, fields...)
}

func serviceBundle(model map[string]any) (gateway.Bundle, error) {
	if !servicePolicy(model) {
		return gateway.Bundle{}, ErrUnsupported
	}
	data := canonical(model["gateway_services"])
	b, err := gateway.Compile(data)
	if err != nil {
		return gateway.Bundle{}, ErrInput
	}
	// First installed scope: preassigned physical links. The surrounding
	// policy, never a service default, owns transit and any translations.
	d := model["gateway_services"].(map[string]any)
	if text(d["dmz_mode"]) == "tagged" || text(d["lan_dmz"]) != "deny" || text(d["dmz_web"]) != "deny" ||
		text(d["routes"]) != "" || text(d["vpn"]) != "" {
		return gateway.Bundle{}, ErrUnsupported
	}
	if text(model["profile"]) == managedProfile && (b.NextHop == "" || len(b.Internal) != 2 || b.RAD == "") {
		return gateway.Bundle{}, ErrUnsupported
	}
	return b, nil
}

// GatewayServices re-derives the service inputs from the revision covered
// by the guardian. No caller-supplied native text or paths are accepted.
func (c *Candidate) GatewayServices() (gateway.Bundle, error) {
	if c == nil {
		return gateway.Bundle{}, ErrInput
	}
	v, e := decode(c.data, 256*1024)
	if e != nil {
		return gateway.Bundle{}, e
	}
	return serviceBundle(v.(map[string]any))
}

type gatewayBinding struct {
	link gateway.Link
	zone *filterZone
}

func bindGateway(model map[string]any, f *filterFacts, w *prefixWork) ([]gatewayBinding, error) {
	if !servicePolicy(model) {
		return nil, nil
	}
	b, e := serviceBundle(model)
	if e != nil {
		return nil, e
	}
	transit := false
	for _, z := range f.zones {
		if z.transit && z.iface == b.WAN.Name {
			transit = true
		}
	}
	if !transit {
		return nil, ErrUnsupported
	}
	var out []gatewayBinding
	for i, l := range b.Internal {
		z := f.byID[[]string{"gateway-lan", "gateway-dmz"}[i]]
		if z == nil || z.transit || z.iface != l.Name || z.id == text(model["management_path"].(map[string]any)["zone_id"]) {
			return nil, ErrUnsupported
		}
		expected := []netip.Prefix{netip.MustParsePrefix(l.IPv4)}
		if l.IPv6 != "" {
			expected = append(expected, netip.MustParsePrefix(l.IPv6))
		}
		if len(z.networks) != len(expected) {
			return nil, ErrUnsupported
		}
		for _, p := range expected {
			if !slices.Contains(z.addresses, p) || !slices.Contains(z.networks, p.Masked()) {
				return nil, ErrUnsupported
			}
		}
		links := 0
		for _, a := range z.addresses {
			if a.Addr().Is6() && a.Addr().IsLinkLocalUnicast() {
				links++
				continue
			}
			if !slices.Contains(expected, a) {
				return nil, ErrUnsupported
			}
		}
		if l.IPv6 != "" && links != 1 {
			return nil, ErrUnsupported
		}
		if err := f.route(z.networks, z.iface, w); err != nil {
			return nil, err
		}
		out = append(out, gatewayBinding{l, z})
	}
	return out, nil
}

// Each PF line must yield exactly one rule for guardian label readback.
// Discovery and initial DHCP precede the ordinary source-network guard.
func (p *filterProgram) gatewayPass(g gatewayBinding) {
	on := " quick on " + strconv.Quote(g.zone.iface) + " "
	emit := func(direction, match, tag string) {
		p.line("pass "+direction+on+match+" label "+strconv.Quote(g.zone.table+"_svc_"+tag), true)
	}
	v4 := netip.MustParsePrefix(g.link.IPv4)
	ip, net := v4.Addr().String(), v4.Masked().String()
	emit("in", "inet proto udp from 0.0.0.0 port 68 to 255.255.255.255 port 67 no state", "discover")
	emit("in", "inet proto udp from "+net+" port 68 to "+ip+" port 67 no state", "renew")
	emit("in", "inet proto udp from "+net+" port 68 to 255.255.255.255 port 67 no state", "rebind")
	emit("out", "inet proto udp from "+ip+" port 67 to 255.255.255.255 port 68 no state", "offer")
	emit("out", "inet proto udp from "+ip+" port 67 to "+net+" port 68 no state", "ack")
	emit("out", "inet proto icmp from "+ip+" to "+net+" icmp-type 8 code 0 keep state (if-bound)", "probe")
	dns := func(family string, a netip.Prefix, tag string) {
		tuple := " from " + a.Masked().String() + " to " + a.Addr().String() + " port 53 "
		emit("in", family+" proto udp"+tuple+"keep state (if-bound)", "dns_udp"+tag)
		emit("in", family+" proto tcp"+tuple+"flags S/SA keep state (if-bound)", "dns_tcp"+tag)
	}
	dns("inet", v4, "4")
	if g.link.IPv6 == "" {
		return
	}
	dns("inet6", netip.MustParsePrefix(g.link.IPv6), "6")
	emit("in", "inet6 proto icmp6 from fe80::/10 to ff02::2 icmp6-type 133 code 0 no state", "rs")
	emit("in", "inet6 proto icmp6 from ::/128 to ff02::2 icmp6-type 133 code 0 no state", "rs_dad")
	emit("out", "inet6 proto icmp6 from fe80::/10 to ff02::1 icmp6-type 134 code 0 no state", "ra")
	emit("out", "inet6 proto icmp6 from fe80::/10 to fe80::/10 icmp6-type 134 code 0 no state", "ra_unicast")
}

// ManagedGateway restricts the installed owner to explicit static assignments.
func (c *Candidate) ManagedGateway() (gateway.Bundle, error) {
	if c == nil {
		return gateway.Bundle{}, ErrInput
	}
	v, e := decode(c.data, 256*1024)
	if e != nil {
		return gateway.Bundle{}, e
	}
	m := v.(map[string]any)
	if text(m["profile"]) != managedProfile {
		return gateway.Bundle{}, ErrUnsupported
	}
	return serviceBundle(m)
}

// Project only after validating the complete preimage. A host number can
// change within its existing connected route. Never project a link, subnet,
// alias, listener, management address or extra kernel route into existence.
func projectStatic(b gateway.Bundle, interfaces []any, assigned map[netip.Addr]bool) error {
	for _, link := range append([]gateway.Link{b.WAN}, b.Internal...) {
		target := netip.MustParsePrefix(link.IPv4)
		count := 0
		for _, raw := range interfaces {
			row := raw.(map[string]any)
			if text(row["name"]) != link.Name {
				continue
			}
			ips := slices.Clone(row["addresses"].([]any))
			for i, a := range ips {
				p := netip.MustParsePrefix(text(a))
				if !p.Addr().Is4() {
					continue
				}
				if p.Masked() != target.Masked() || (p != target && assigned[target.Addr()]) {
					return ErrRoute
				}
				count++
				ips[i] = link.IPv4
			}
			row["addresses"] = ips
		}
		if count != 1 {
			return ErrRoute
		}
	}
	return nil
}
