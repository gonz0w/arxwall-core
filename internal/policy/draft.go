// SPDX-License-Identifier: BSD-3-Clause
package policy

import (
	"errors"
	"slices"
)

var (
	ErrRuleMissing  = errors.New("rule ID not found in this draft")
	ErrRuleExists   = errors.New("rule ID already exists in this draft")
	ErrRuleID       = errors.New("replacement must keep the rule ID")
	ErrRulePosition = errors.New("choose another rule as the insertion point")
	ErrRuleLinked   = errors.New("rule belongs to a publication and cannot be removed or disabled")
)

// RuleEdit changes only the ordered access rules in a detached policy.
// Before is a stable ID. An empty Before places an added or moved rule last.
type RuleEdit struct {
	Action, ID, Before string
	Rule               []byte
}

// EditRule never edits the supplied candidate. Revalidate the entire result,
// including service, zone and translation links, before returning any bytes.
func EditRule(base *Candidate, edit RuleEdit) (*Candidate, error) {
	doc, _, err := changeDocument(base)
	if err != nil {
		return nil, err
	}
	rules := doc["rules"].([]any)
	find := func(id string) int {
		return slices.IndexFunc(rules, func(r any) bool { return r.(map[string]any)["id"] == id })
	}
	if (edit.Before != "" && edit.Action != "move" && edit.Action != "add") ||
		(len(edit.Rule) > 0 && edit.Action != "add" && edit.Action != "replace") {
		return nil, ErrInput
	}
	var rule map[string]any
	if edit.Action == "add" || edit.Action == "replace" {
		v, err := decode(edit.Rule, 256*1024)
		if err != nil {
			return nil, err
		}
		var ok bool
		rule, ok = v.(map[string]any)
		if !ok || !identifier(text(rule["id"])) {
			return nil, ErrInput
		}
	}
	if edit.Action == "add" {
		if edit.ID != "" {
			return nil, ErrInput
		}
		if find(text(rule["id"])) >= 0 {
			return nil, ErrRuleExists
		}
	} else {
		i := find(edit.ID)
		if i < 0 {
			return nil, ErrRuleMissing
		}
		current := rules[i].(map[string]any)
		switch edit.Action {
		case "replace":
			if rule["id"] != edit.ID {
				return nil, ErrRuleID
			}
			rules[i] = rule
		case "enable", "disable", "remove":
			if edit.Action != "enable" {
				for _, raw := range doc["translations"].([]any) {
					if raw.(map[string]any)["access_rule_id"] == edit.ID {
						return nil, ErrRuleLinked
					}
				}
			}
			if edit.Action == "remove" {
				rules = slices.Delete(rules, i, i+1)
			} else {
				current["enabled"] = edit.Action == "enable"
			}
		case "move":
			if edit.Before == edit.ID {
				return nil, ErrRulePosition
			}
			rule = current
			rules = slices.Delete(rules, i, i+1)
		default:
			return nil, ErrInput
		}
	}
	if edit.Action == "move" || edit.Action == "add" {
		pos := len(rules)
		if edit.Before != "" {
			pos = find(edit.Before)
			if pos < 0 {
				return nil, ErrRuleMissing
			}
		}
		rules = slices.Insert(rules, pos, any(rule))
	}
	doc["rules"] = rules
	return ParseCandidate(canonical(doc))
}
