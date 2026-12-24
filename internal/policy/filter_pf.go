// SPDX-License-Identifier: BSD-3-Clause
package policy

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

func (p *filterProgram) fixed(f *filterFacts, mz *filterZone, management map[string]any, sources []netip.Prefix, w *prefixWork, header string, publications []*publicationBinding) error {
	for _, s := range []string{
		header,
		"set block-policy drop", "set ruleset-optimization none",
		"set state-policy if-bound", "set reassemble yes",
		"set limit { states 10000, frags 1024 }", "set timeout frag 30", "set skip on lo0",
	} {
		p.line(s, false)
	}
	tables := map[string][]netip.Prefix{"arx_gateway": f.gateways}
	for _, z := range f.zones {
		if z.transit {
			tables["arx_transit_source"] = f.localProtect
		} else {
			tables[z.table+"_source"] = append(slices.Clone(z.networks), netip.MustParsePrefix("fe80::/10"))
		}
		own, nets := []netip.Prefix{}, []netip.Prefix{}
		for _, a := range z.addresses {
			if a.Addr().Is6() {
				own = append(own, hostPrefix(a.Addr()))
			}
		}
		for _, n := range z.networks {
			if n.Addr().Is6() {
				nets = append(nets, n)
			}
		}
		if len(own) > 0 {
			multicast := []netip.Prefix{netip.MustParsePrefix("ff02::1/128"), netip.MustParsePrefix("ff02::1:ff00:0/104")}
			tables[z.table+"_ndi_src"] = append(slices.Clone(nets), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("::/128"))
			tables[z.table+"_ndi_dst"] = append(slices.Clone(own), multicast...)
			tables[z.table+"_ndo_src"] = append(slices.Clone(own), netip.MustParsePrefix("::/128"))
			tables[z.table+"_ndo_dst"] = append(append(slices.Clone(nets), netip.MustParsePrefix("fe80::/10")), multicast...)
		}
	}
	if len(tables) > 128 {
		return ErrBudget
	}
	names := make([]string, 0, len(tables))
	for name := range tables {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		ps := w.normalize(tables[name])
		if w.err != nil {
			return w.err
		}
		if len(ps) == 0 {
			continue
		}
		values := make([]string, 0, len(ps))
		for _, prefix := range ps {
			values = append(values, prefix.String())
		}
		p.line("table <"+name+"> const { "+strings.Join(values, ", ")+" }", false)
	}
	for _, v6 := range []bool{false, true} {
		p.line("block in quick "+family(v6)+` from <arx_gateway> to any label "arx_gateway_source`+familyDigit(v6)+`"`, true)
	}
	for _, g := range p.gatewayLinks {
		p.gatewayPass(g)
	}
	for _, z := range f.zones {
		if !hasFamily(z.addresses, true) {
			continue
		}
		for _, dir := range []string{"in", "out"} {
			which := "ndi"
			if dir == "out" {
				which = "ndo"
			}
			for _, typ := range []int{135, 136} {
				t := strconv.Itoa(typ)
				p.line("pass "+dir+" quick on "+strconv.Quote(z.iface)+" inet6 proto icmp6 from <"+z.table+"_"+which+"_src> to <"+z.table+"_"+which+"_dst> icmp6-type "+t+` code 0 no state label "`+z.table+"_nd_"+dir+"_"+t+`"`, true)
			}
		}
		for _, dir := range []string{"in", "out"} {
			types := []int{130, 131, 132, 143}
			if dir == "out" {
				types = []int{131, 132, 143}
			}
			for _, typ := range types {
				t := strconv.Itoa(typ)
				p.line("pass "+dir+" quick on "+strconv.Quote(z.iface)+" inet6 proto icmp6 from fe80::/10 to ff02::/16 icmp6-type "+t+` code 0 no state label "`+z.table+"_mld_"+dir+"_"+t+`"`, true)
			}
		}
	}
	for _, z := range f.zones {
		for _, v6 := range []bool{false, true} {
			selector, label := "! <"+z.table+"_source>", z.table+"_source"
			if z.transit {
				selector, label = "<arx_transit_source>", z.table+"_transit"
			}
			p.line("block in quick on "+strconv.Quote(z.iface)+" "+family(v6)+" from "+selector+` to any label "`+label+familyDigit(v6)+`"`, true)
		}
	}
	port, _ := integer(management["destination_port"], 1, 65535)
	for i, s := range sources {
		p.line("pass in quick on "+strconv.Quote(mz.iface)+" "+family(s.Addr().Is6())+" proto tcp from "+s.String()+" to "+text(management["destination_address"])+" port "+strconv.FormatUint(port, 10)+` flags S/SA keep state (if-bound) label "arx_management_`+strconv.Itoa(i)+`"`, true)
	}
	p.publicationMatches(publications, w)
	for _, v6 := range []bool{false, true} {
		p.line("block quick "+family(v6)+` from any to <arx_gateway> label "arx_gateway_destination`+familyDigit(v6)+`"`, true)
	}
	return p.err
}

func (p *filterProgram) access(r, service map[string]any, sourceZone, destinationZone *filterZone, sources []sourceFragment, destinations []netip.Prefix) ([]any, error) {
	proto := text(service["protocol"])
	selectors := []string{}
	if proto == "tcp" || proto == "udp" {
		for _, raw := range service["ports"].([]any) {
			port := raw.(map[string]any)
			a, _ := integer(port["first"], 1, 65535)
			b, _ := integer(port["last"], 1, 65535)
			s := " port " + strconv.FormatUint(a, 10)
			if a != b {
				s += ":" + strconv.FormatUint(b, 10)
			}
			selectors = append(selectors, s)
		}
	} else {
		for _, raw := range service["icmp_types"].([]any) {
			n, _ := integer(raw, 0, 255)
			selectors = append(selectors, " "+proto+"-type "+strconv.FormatUint(n, 10)+" code 0")
		}
	}
	labels := []any{}
	tag := "arx_r_" + strings.ReplaceAll(text(r["id"]), "-", "_")
	ordinal := 0
	for _, fragment := range sources {
		source := fragment.prefix
		for _, destination := range destinations {
			for _, selector := range selectors {
				tuple := " " + family(source.Addr().Is6()) + " proto " + proto + " from " + source.String() + " to " + destination.String() + selector
				suffix := "_" + strconv.Itoa(ordinal)
				if text(r["action"]) == "deny" {
					label := tag + "_d" + suffix
					if p.denySamples && text(r["log"]) == "bounded" {
						logLabel := tag + "_l" + suffix
						p.sampleDeny(text(r["id"]), strconv.Quote(sourceZone.iface)+tuple, logLabel, label)
						labels = append(labels, logLabel)
					}
					p.line("block in quick on "+strconv.Quote(sourceZone.iface)+tuple+" label "+strconv.Quote(label), true)
					labels = append(labels, label)
				} else {
					state := " keep state (if-bound)"
					if proto == "tcp" {
						state = " flags S/SA" + state
					}
					inLabel, outLabel := tag+"_i"+suffix, tag+"_o"+suffix
					p.line("pass in quick on "+strconv.Quote(sourceZone.iface)+tuple+state+" tag "+strconv.Quote(tag)+" label "+strconv.Quote(inLabel), true)
					nat := ""
					if fragment.translation != nil {
						nat = " nat-to " + fragment.translation.address
					}
					p.line("pass out quick on "+strconv.Quote(destinationZone.iface)+tuple+state+" tagged "+strconv.Quote(tag)+" received-on "+strconv.Quote(sourceZone.iface)+nat+" label "+strconv.Quote(outLabel), true)
					if fragment.translation != nil && p.err == nil {
						fragment.translation.labels = append(fragment.translation.labels, outLabel)
					}
					labels = append(labels, inLabel, outLabel)
				}
				if p.err != nil {
					return nil, p.err
				}
				ordinal++
			}
		}
	}
	return labels, nil
}
