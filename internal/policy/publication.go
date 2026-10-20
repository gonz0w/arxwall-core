// SPDX-License-Identifier: BSD-3-Clause
package policy

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

const publicationProfile = "openbsd-7.9-routed-static-publish-v1"

type publicationBinding struct {
	intent               map[string]any
	ingress, target      *filterZone
	prefixes             []netip.Prefix
	labels, accessLabels []any
}

// CompilePublications returns declared static publication/SNAT source previews.
// It performs no observation, listener operation, native parse or activation.
func CompilePublications(candidate *Candidate, declaredFactsJSON []byte) (*FilterPreview, error) {
	return compilePolicy(candidate, declaredFactsJSON, publicationMode)
}

func bindPublications(model map[string]any, f *filterFacts, info *publicationFacts, w *prefixWork) ([]*publicationBinding, error) {
	rules := model["rules"].([]any)
	indices := map[string]int{}
	services := map[string]map[string]any{}
	for i, raw := range rules {
		if !w.step() {
			return nil, w.err
		}
		indices[text(raw.(map[string]any)["id"])] = i
	}
	for _, raw := range model["services"].([]any) {
		if !w.step() {
			return nil, w.err
		}
		s := raw.(map[string]any)
		services[text(s["id"])] = s
	}
	out := []*publicationBinding{}
	for _, raw := range model["translations"].([]any) {
		t := raw.(map[string]any)
		if text(t["kind"]) != "publish-ipv4" {
			continue
		}
		in, target := f.byID[text(t["ingress_zone_id"])], f.byID[text(t["target_zone_id"])]
		external := netip.MustParseAddr(text(t["external_address"]))
		address := netip.MustParseAddr(text(t["target_address"]))
		owned := false
		for _, p := range in.addresses {
			if !w.step() {
				return nil, w.err
			}
			owned = owned || p.Addr() == external
		}
		if !owned || w.contains(address, f.exclusions) || w.contains(address, info.protected) {
			return nil, refusedWork(w, ErrUnsupported)
		}
		port, _ := integer(t["external_port"], 1, 65535)
		for _, l := range info.listeners {
			if !w.step() {
				return nil, w.err
			}
			if l.protocol == text(t["protocol"]) && l.port == port && (l.address == external || l.address.IsUnspecified()) {
				return nil, ErrUnsupported
			}
		}
		mgmt := model["management_path"].(map[string]any)
		if !w.step() {
			return nil, w.err
		}
		mp, _ := integer(mgmt["destination_port"], 1, 65535)
		if text(t["protocol"]) == "tcp" && text(mgmt["destination_address"]) == external.String() && mp == port {
			return nil, ErrUnsupported
		}
		index := indices[text(t["access_rule_id"])]
		rule := rules[index].(map[string]any)
		source := rule["source"].(map[string]any)
		ps, _ := prefixes(source["cidrs"], "ipv4")
		removed := append(slices.Clone(f.exclusions), f.localProtect...)
		ps = w.subtract(ps, removed)
		if w.err != nil {
			return nil, w.err
		}
		if len(ps) == 0 {
			return nil, ErrUnsupported
		}
		if e := f.route(ps, in.iface, w); e != nil {
			return nil, e
		}
		if e := f.route([]netip.Prefix{hostPrefix(address)}, target.iface, w); e != nil {
			return nil, e
		}
		for _, previous := range rules[:index] {
			if !w.step() {
				return nil, w.err
			}
			r := previous.(map[string]any)
			if !r["enabled"].(bool) || text(r["family"]) != "ipv4" {
				continue
			}
			src, dst := r["source"].(map[string]any), r["destination"].(map[string]any)
			s := services[text(r["service_id"])]
			if text(src["zone_id"]) != in.id || text(dst["zone_id"]) != target.id || text(s["protocol"]) != text(t["protocol"]) {
				continue
			}
			dp, _ := prefixes(dst["cidrs"], "ipv4")
			if !w.contains(address, dp) {
				if w.err != nil {
					return nil, w.err
				}
				continue
			}
			tp, _ := integer(t["target_port"], 1, 65535)
			matches := false
			for _, rawPort := range s["ports"].([]any) {
				if !w.step() {
					return nil, w.err
				}
				p := rawPort.(map[string]any)
				first, _ := integer(p["first"], 1, 65535)
				last, _ := integer(p["last"], 1, 65535)
				matches = matches || first <= tp && tp <= last
			}
			if !matches {
				continue
			}
			prior, _ := prefixes(src["cidrs"], "ipv4")
			// ps already excludes every globally forbidden transit source, so
			// raw prior selectors intersect ps iff their surviving selectors do.
			for _, a := range ps {
				for _, b := range prior {
					if !w.step() {
						return nil, w.err
					}
					if a.Overlaps(b) {
						return nil, ErrUnsupported
					}
				}
			}
		}
		out = append(out, &publicationBinding{intent: t, ingress: in, target: target, prefixes: ps, labels: []any{}, accessLabels: []any{}})
	}
	return out, nil
}

func refusedWork(w *prefixWork, fallback error) error {
	if w.err != nil {
		return w.err
	}
	return fallback
}

func (p *filterProgram) publicationMatches(bindings []*publicationBinding, w *prefixWork) {
	for _, b := range bindings {
		t := b.intent
		ep, _ := integer(t["external_port"], 1, 65535)
		tp, _ := integer(t["target_port"], 1, 65535)
		for i, source := range b.prefixes {
			if !w.step() {
				p.err = w.err
				return
			}
			label := "arx_p_" + strings.ReplaceAll(text(t["id"]), "-", "_") + "_r_" + strconv.Itoa(i)
			p.line("match in on "+strconv.Quote(b.ingress.iface)+" inet proto "+text(t["protocol"])+" from "+source.String()+" to "+text(t["external_address"])+" port "+strconv.FormatUint(ep, 10)+" rdr-to "+text(t["target_address"])+" port "+strconv.FormatUint(tp, 10)+" label "+strconv.Quote(label), true)
			if p.err != nil {
				return
			}
			b.labels = append(b.labels, label)
		}
	}
}

func publicationReview(b *publicationBinding) map[string]any {
	t := b.intent
	tuple := func(zone, address, port string) map[string]any {
		return map[string]any{"zone_id": t[zone], "address": t[address], "port": t[port], "protocol": t["protocol"]}
	}
	return map[string]any{"intent": t, "source_cidrs": prefixValues(b.prefixes), "disposition": "emitted", "original_tuple": tuple("ingress_zone_id", "external_address", "external_port"), "translated_tuple": tuple("target_zone_id", "target_address", "target_port"), "access_rule_id": t["access_rule_id"], "labels": b.labels, "native_rule_count": filterNumber(len(b.labels)), "access_labels": b.accessLabels}
}
