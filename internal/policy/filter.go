// SPDX-License-Identifier: BSD-3-Clause
package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

var (
	ErrRoute  = errors.New("declared filter route refused")
	ErrBudget = errors.New("filter preview budget exceeded")
)

const filterProfile = "openbsd-7.9-routed-static-filter-v1"
const maxFilterRules = 4096
const maxFilterBytes = 1 << 20
const maxFilterReviewBytes = 2 << 20

type compilerMode uint8

const (
	filterMode compilerMode = iota
	sourceNATMode
	publicationMode
	denySampleMode
)

// FilterPreview is inert, unqualified source output, with no plan/apply authority.
// Its zero value is unavailable; both exports detach the caller's storage.
type FilterPreview struct{ pf, review []byte }

func (p *FilterPreview) PF() []byte {
	if p == nil {
		return nil
	}
	return slices.Clone(p.pf)
}
func (p *FilterPreview) Canonical() []byte {
	if p == nil {
		return nil
	}
	return slices.Clone(p.review)
}

func filterHash(domain string, b []byte) string {
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write(b)
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}
func filterNumber(n int) json.Number { return json.Number(strconv.Itoa(n)) }

// CompileFilter consumes a validated immutable Candidate and bounded declared
// facts. It performs no native observation or I/O and returns nil on every refusal.
func CompileFilter(candidate *Candidate, declaredFactsJSON []byte) (*FilterPreview, error) {
	return compilePolicy(candidate, declaredFactsJSON, filterMode)
}

func compilePolicy(candidate *Candidate, declaredFactsJSON []byte, mode compilerMode) (*FilterPreview, error) {
	return compilePolicyWithWork(candidate, declaredFactsJSON, mode, &prefixWork{})
}

func compilePolicyWithWork(candidate *Candidate, declaredFactsJSON []byte, mode compilerMode, w *prefixWork) (*FilterPreview, error) {
	if candidate == nil || len(candidate.data) == 0 {
		return nil, ErrInput
	}
	// Candidate.data is private and can only be populated by ParseCandidate.
	// Reuse the closed decoder; no independent permissive policy parser exists.
	v, e := decode(candidate.data, 256*1024)
	if e != nil {
		return nil, ErrInput
	}
	model := v.(map[string]any)
	withSourceNAT := mode != filterMode
	withPublications := mode == publicationMode || mode == denySampleMode
	withDenySamples := mode == denySampleMode
	if withDenySamples {
		for _, raw := range model["rules"].([]any) {
			r := raw.(map[string]any)
			if text(r["log"]) == "bounded" && text(r["action"]) != "deny" {
				return nil, ErrUnsupported
			}
		}
	}
	if !withSourceNAT && len(model["translations"].([]any)) != 0 {
		return nil, ErrUnsupported
	}
	if !withPublications {
		for _, raw := range model["translations"].([]any) {
			if text(raw.(map[string]any)["kind"]) == "publish-ipv4" {
				return nil, ErrUnsupported
			}
		}
	}
	var f *filterFacts
	var publicationInfo *publicationFacts
	if withPublications {
		f, publicationInfo, e = parsePublicationFacts(model, declaredFactsJSON, w)
	} else {
		f, e = parseFilterFacts(model, declaredFactsJSON, w)
	}
	if e != nil {
		return nil, e
	}
	mgmt := model["management_path"].(map[string]any)
	mz := f.byID[text(mgmt["zone_id"])]
	ma := netip.MustParseAddr(text(mgmt["destination_address"]))
	owned := false
	for _, p := range mz.addresses {
		owned = owned || p.Addr() == ma
	}
	if !owned || w.contains(ma, routedExclusions()) {
		return nil, ErrUnsupported
	}
	mp, _ := prefixes(mgmt["source_cidrs"], text(mgmt["family"]))
	ms := w.subtract(mp, f.exclusions)
	if w.err != nil {
		return nil, w.err
	}
	if len(ms) == 0 {
		return nil, ErrUnsupported
	}
	if e = f.route(ms, mz.iface, w); e != nil {
		return nil, e
	}
	nats := []*sourceNATBinding{}
	profile, header := filterProfile, "# Arxwall F-L01/1 declared-static filter preview"
	if withSourceNAT {
		nats, e = bindSourceNAT(model, f, w)
		if e != nil {
			return nil, e
		}
		profile, header = sourceNATProfile, "# Arxwall F-S01/1 declared-static source-NAT preview"
	}
	publications := []*publicationBinding{}
	if withPublications {
		publications, e = bindPublications(model, f, publicationInfo, w)
		if e != nil {
			return nil, e
		}
		profile, header = publicationProfile, "# Arxwall F-P01/1 declared-static publication preview"
	}
	if withDenySamples {
		profile, header = denySampleProfile, "# Arxwall L-P01/1 declared-static explicit-deny sample preview"
	}
	gatewayLinks, e := bindGateway(model, f, w)
	if e != nil {
		return nil, e
	}
	program := &filterProgram{denySamples: withDenySamples, gatewayLinks: gatewayLinks}
	if e = program.fixed(f, mz, mgmt, ms, w, header, publications); e != nil {
		return nil, e
	}
	services := map[string]map[string]any{}
	for _, raw := range model["services"].([]any) {
		s := raw.(map[string]any)
		services[text(s["id"])] = s
	}
	reviews := []any{}
	reviewBytes := 0
	for _, raw := range model["rules"].([]any) {
		r := raw.(map[string]any)
		s := services[text(r["service_id"])]
		proto := text(s["protocol"])
		source, destination := r["source"].(map[string]any), r["destination"].(map[string]any)
		sz, dz := f.byID[text(source["zone_id"])], f.byID[text(destination["zone_id"])]
		if text(r["log"]) != "none" && !withDenySamples || sz == dz {
			return nil, ErrUnsupported
		}
		if proto == "icmp" || proto == "icmp6" {
			types := s["icmp_types"].([]any)
			want := uint64(8)
			if proto == "icmp6" {
				want = 128
			}
			if len(types) != 1 {
				return nil, ErrUnsupported
			}
			n, _ := integer(types[0], 0, 255)
			if n != want {
				return nil, ErrUnsupported
			}
		}
		review := map[string]any{"intent": r, "service": s, "source_cidrs": []any{}, "destination_cidrs": []any{}, "disposition": "disabled", "native_rule_count": filterNumber(0), "labels": []any{}}
		if withSourceNAT {
			review["source_nat_fragments"] = []any{}
		}
		if r["enabled"].(bool) {
			v6 := text(r["family"]) == "ipv6"
			if !hasFamily(sz.networks, v6) || !hasFamily(dz.networks, v6) || !hasFamily(sz.addresses, v6) || !hasFamily(dz.addresses, v6) {
				return nil, ErrUnsupported
			}
			sp, _ := prefixes(source["cidrs"], text(r["family"]))
			dp, _ := prefixes(destination["cidrs"], text(r["family"]))
			se, de := slices.Clone(f.exclusions), slices.Clone(f.exclusions)
			if sz.transit {
				se = append(se, f.localProtect...)
			}
			if dz.transit {
				de = append(de, f.localProtect...)
			}
			sp, dp = w.subtract(sp, se), w.subtract(dp, de)
			if w.err != nil {
				return nil, w.err
			}
			review["source_cidrs"], review["destination_cidrs"] = prefixValues(sp), prefixValues(dp)
			review["disposition"] = "empty"
			// Empty intent on one side cannot conceal an unknown surviving path.
			if e = f.route(sp, sz.iface, w); e != nil {
				return nil, e
			}
			if e = f.route(dp, dz.iface, w); e != nil {
				return nil, e
			}
			fragments := plainFragments(sp)
			if withSourceNAT && text(r["action"]) == "allow" {
				fragments, e = partitionSourceNAT(sp, sz.id, dz.id, proto, nats, w)
				if e != nil {
					return nil, e
				}
			}
			if len(sp) > 0 && len(dp) > 0 {
				labels, e := program.access(r, s, sz, dz, fragments, dp)
				if e != nil {
					return nil, e
				}
				review["disposition"], review["labels"], review["native_rule_count"] = "emitted", labels, filterNumber(len(labels))
				if withSourceNAT && text(r["action"]) == "allow" {
					review["source_nat_fragments"] = fragmentValues(fragments)
				}
				for _, publication := range publications {
					if !w.step() {
						return nil, w.err
					}
					if text(publication.intent["access_rule_id"]) == text(r["id"]) {
						publication.accessLabels = slices.Clone(labels)
					}
				}
			}
		}
		// Bound aggregate review storage before appending another source record.
		n := len(canonical(review)) + 1
		if n > maxFilterReviewBytes-reviewBytes {
			return nil, ErrBudget
		}
		reviewBytes += n
		reviews = append(reviews, review)
	}
	program.line(`block quick all label "arx_default"`, true)
	if program.err != nil {
		return nil, program.err
	}
	pf := []byte(program.body.String())
	bindings := []any{}
	for _, z := range f.zones {
		bindings = append(bindings, map[string]any{"id": z.id, "name": z.name, "interface": z.iface, "index": json.Number(strconv.FormatUint(z.index, 10)), "table_prefix": z.table})
	}
	report := map[string]any{"version": filterNumber(1), "compiler_profile": filterProfile, "policy_revision": candidate.Revision(), "facts_revision": filterHash("arxwall-filter-facts-v1\n", f.canonical), "pf_sha256": filterHash("", pf), "native_rule_count": filterNumber(program.rules), "zone_bindings": bindings, "management": map[string]any{"intent": mgmt, "source_cidrs": prefixValues(ms)}, "rules": reviews, "coverage_gaps": []any{
		"Topology facts are declared, not native observations.",
		"Native syntax, flow, state and resource qualification is unrun.",
		"Stock PF related-state/ND/MLD semantics; stronger controls are deferred in Core #97.",
		"NAT/publication and bounded logging are unsupported.",
		"Plan, verifier, activation and recovery authority are unavailable.",
		"PF text alone does not establish effective traffic or exposure.",
	}}
	if withSourceNAT {
		report["compiler_profile"] = profile
		report["translations"] = sourceNATReview(nats)
		report["coverage_gaps"].([]any)[3] = "Only explicit static IPv4 TCP/UDP source NAT is supported; publication and bounded logging are unsupported."
	}
	if withPublications {
		translations := report["translations"].([]any)
		for _, b := range publications {
			translations = append(translations, publicationReview(b))
		}
		slices.SortFunc(translations, func(a, b any) int {
			if !w.step() {
				return 0
			}
			x, y := a.(map[string]any)["intent"].(map[string]any), b.(map[string]any)["intent"].(map[string]any)
			return compareText(text(x["id"]), text(y["id"]))
		})
		if w.err != nil {
			return nil, w.err
		}
		report["translations"] = translations
		report["facts_revision"] = filterHash("arxwall-publication-facts-v1\n", f.canonical)
		gaps := report["coverage_gaps"].([]any)
		gaps[3] = "Static IPv4 TCP/UDP source NAT and publication are supported; bounded logging is unsupported."
		report["coverage_gaps"] = append(gaps, "Publication-linked allows also govern directly routed target traffic; listener absence is declared, not observed.")
	}
	if withDenySamples {
		report["logging"] = program.denySampleReview()
		gaps := report["coverage_gaps"].([]any)
		gaps[3] = "Static IPv4 TCP/UDP source NAT/publication and explicit-deny log selection are supported as source previews; allow logging is unsupported."
		report["coverage_gaps"] = append(gaps,
			"Deny log matches are sampled intent, not observed final disposition or a strict kernel-rate/resource bound.",
			"Logging sink ownership, metadata-only collection and runtime bounded retention are unqualified and unavailable.")
	}
	if len(gatewayLinks) > 0 {
		report["gateway_services"] = model["gateway_services"]
	}
	review := canonical(report)
	if len(review) > maxFilterReviewBytes {
		return nil, ErrBudget
	}
	return &FilterPreview{pf: pf, review: review}, nil
}

type filterProgram struct {
	gatewayLinks  []gatewayBinding
	body          strings.Builder
	rules         int
	err           error
	denySamples   bool
	denySelectors []any
}

func (p *filterProgram) line(s string, rule bool) {
	if p.err != nil {
		return
	}
	if len(s)+1 > maxFilterBytes-p.body.Len() || rule && p.rules == maxFilterRules {
		p.err = ErrBudget
		return
	}
	p.body.WriteString(s)
	p.body.WriteByte('\n')
	if rule {
		p.rules++
	}
}

func family(v6 bool) string {
	if v6 {
		return "inet6"
	}
	return "inet"
}
func familyDigit(v6 bool) string {
	if v6 {
		return "6"
	}
	return "4"
}
