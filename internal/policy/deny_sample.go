// SPDX-License-Identifier: BSD-3-Clause
package policy

import "strconv"

const denySampleProfile = "openbsd-7.9-routed-static-deny-sample-v1"
const maxDenySelectors = 32

// CompileDenySamples previews explicit-deny log selection with static publication
// and source NAT. It performs no I/O, capture, native parse or activation. Its
// PF_MATCH metadata is not a final disposition or bounded runtime logging claim.
func CompileDenySamples(candidate *Candidate, declaredFactsJSON []byte) (*FilterPreview, error) {
	return compilePolicy(candidate, declaredFactsJSON, denySampleMode)
}

func (p *filterProgram) sampleDeny(ruleID, predicate, logLabel, denyLabel string) {
	if p.err != nil {
		return
	}
	if len(p.denySelectors) == maxDenySelectors {
		p.err = ErrBudget
		return
	}
	index := p.rules
	p.line("match in log (to pflog0) on "+predicate+" max-pkt-rate 1/1 label "+strconv.Quote(logLabel), true)
	if p.err == nil {
		p.denySelectors = append(p.denySelectors, map[string]any{
			"rule_id": ruleID, "log_label": logLabel, "deny_label": denyLabel,
			"native_rule_index": filterNumber(index), "deny_rule_index": filterNumber(index + 1),
		})
	}
}

func (p *filterProgram) denySampleReview() map[string]any {
	selectors := p.denySelectors
	if selectors == nil {
		selectors = []any{}
	}
	return map[string]any{
		"event_kind": "explicit-deny-match", "sink": "pflog0", "collector_status": "unavailable",
		"native_selector_limit": filterNumber(maxDenySelectors), "native_selector_count": filterNumber(len(selectors)),
		"threshold": map[string]any{"packets": filterNumber(1), "seconds": filterNumber(1), "semantics": "stock-pf-decaying"},
		"selectors": selectors,
	}
}
