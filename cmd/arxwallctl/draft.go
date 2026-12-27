// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/gonz0w/arxwall-core/internal/gateway"
	"github.com/gonz0w/arxwall-core/internal/policy"
)

const draftHelp = `Work on a local policy draft. No connection to Core or change to live rules.
Usage
  arxwallctl draft list
  arxwallctl draft gateway-export
  arxwallctl draft gateway-replace
  arxwallctl draft gateway-static
  arxwallctl draft add [before ID]
  arxwallctl draft replace ID
  arxwallctl draft enable|disable|remove ID
  arxwallctl draft move ID before OTHER
  arxwallctl draft move ID last
  arxwallctl draft review
  arxwallctl draft exposure
  arxwallctl draft access

Read a policy from stdin. For gateway-export, extract the gateway draft.
For gateway-replace, follow the policy with a complete gateway draft.
Only DHCP and DNS settings may differ. For gateway-static, use the same
inputs with a managed-static policy to also edit IPv4 host addresses
within existing subnets and the WAN next hop. Compare with draft review.
For add or replace, follow it with one complete rule object.
For review, follow it with the proposed policy. For exposure,
follow it with declared-static-publication-v1 facts to check IPv4 port
forwards offline. For access, supply the same two documents followed by
one fresh flow after destination translation. Example third document
  {"from":"lan","source":"192.0.2.25","to":"dmz","destination":"198.51.100.20","protocol":"tcp","port":443}
Use tcp or udp with a port, or echo without a port.
Live reachability remains unknown. Edits write
a validated draft to stdout. Redirect to a new file, never the input file.
Use stable rule IDs. The first enabled matching rule takes precedence.`

func parseEdit(args []string) (policy.RuleEdit, bool) {
	var e policy.RuleEdit
	if len(args) == 0 {
		return e, false
	}
	e.Action = args[0]
	switch e.Action {
	case "list", "gateway-export", "gateway-replace", "gateway-static", "review", "exposure", "access":
		return e, len(args) == 1
	case "add":
		if len(args) == 1 {
			return e, true
		}
	case "replace", "enable", "disable", "remove":
		if len(args) != 2 || args[1] == "" {
			return e, false
		}
		e.ID = args[1]
		return e, true
	case "move":
		if len(args) < 3 || args[1] == "" {
			return e, false
		}
		e.ID = args[1]
		args = args[1:]
		if len(args) == 2 && args[1] == "last" {
			return e, true
		}
	default:
		return e, false
	}
	if len(args) != 3 || args[1] != "before" || args[2] == "" {
		return e, false
	}
	e.Before = args[2]
	return e, true
}

// RawMessage frames adjacent JSON objects without repairing invalid text,
// losing duplicate keys or interpreting numbers before strict policy parsing.
func draftInput(in io.Reader, action string) (*policy.Candidate, []byte, error) {
	const limit = 256 * 1024
	maximum := limit
	switch action {
	case "review", "add", "replace":
		maximum *= 2
	case "gateway-replace", "gateway-static":
		maximum += gateway.Limit
	case "exposure":
		maximum += 64 * 1024
	case "access":
		maximum += 64*1024 + 1024
	}
	data, err := io.ReadAll(io.LimitReader(in, int64(maximum)+1))
	if err != nil || len(data) > maximum {
		return nil, nil, policy.ErrInput
	}
	if maximum == limit {
		c, err := policy.ParseCandidate(data)
		return c, nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	var first, second json.RawMessage
	if dec.Decode(&first) != nil || dec.Decode(&second) != nil {
		return nil, nil, policy.ErrInput
	}
	if action == "gateway-replace" || action == "gateway-static" || action == "exposure" || action == "access" {
		// Keep padding in the individual input byte budgets. Inter-object whitespace
		// belongs to the policy. The second parser checks for trailing data.
		split := int(dec.InputOffset()) - len(second)
		c, err := policy.ParseCandidate(data[:split])
		return c, data[split:], err
	}
	if dec.Decode(new(json.RawMessage)) != io.EOF {
		return nil, nil, policy.ErrInput
	}
	c, err := policy.ParseCandidate(first)
	return c, second, err
}

func draft(args []string, in io.Reader, out, diagnostic io.Writer) int {
	if len(args) == 1 && args[0] == "--help" {
		_, err := fmt.Fprintln(out, draftHelp)
		if err != nil {
			return 1
		}
		return 0
	}
	edit, ok := parseEdit(args)
	if !ok {
		fmt.Fprintln(diagnostic, draftHelp)
		return 2
	}
	base, extra, err := draftInput(in, edit.Action)
	if err != nil && edit.Action == "access" {
		fmt.Fprintln(diagnostic, "Access unavailable. Supply a policy, declared network facts and a fresh flow.")
		return 1
	}
	if err != nil && edit.Action == "exposure" {
		fmt.Fprintln(diagnostic, "Exposure unavailable. Supply a valid policy followed by declared-static-publication-v1 facts.")
		return 1
	}
	if err != nil {
		fmt.Fprintln(diagnostic, "Expected a complete policy and any required second object on stdin.")
		return 1
	}
	var result []byte
	switch edit.Action {
	case "gateway-export":
		result, err = base.GatewayDraft()
	case "gateway-replace", "gateway-static":
		var next *policy.Candidate
		if edit.Action == "gateway-static" {
			next, err = base.ReplaceStaticGateway(extra)
		} else {
			next, err = base.ReplaceGatewayServices(extra)
		}
		if err == nil {
			result = next.Canonical()
		}
	case "list":
		result, err = listDraft(base)
	case "access":
		result, err = accessDraft(base, extra)
	case "exposure":
		result, err = exposureDraft(base, extra)
	case "review":
		var next *policy.Candidate
		next, err = policy.ParseCandidate(extra)
		if err == nil {
			result, err = reviewDraft(base, next)
		}
	default:
		edit.Rule = extra
		var next *policy.Candidate
		next, err = policy.EditRule(base, edit)
		if err == nil {
			result = next.Canonical()
		}
	}
	if err != nil {
		fmt.Fprintln(diagnostic, err)
		return 1
	}
	if n, err := out.Write(result); err != nil || n != len(result) {
		fmt.Fprintln(diagnostic, "Draft output incomplete. Discard the output file.")
		return 1
	}
	return 0
}

type endpoint struct {
	Zone  string `json:"zone_id"`
	CIDRs []string
}

type draftRule struct {
	ID, Name, Action, Family, Log string
	Enabled                       bool
	Source, Destination           endpoint
	Service                       string `json:"service_id"`
}

func (r draftRule) print(out *bytes.Buffer, prefix string) {
	state := "disabled"
	if r.Enabled {
		state = "enabled"
	}
	fmt.Fprintf(out, "%s%s %q  %s %s %s  service %s  log %s\n", prefix, r.ID, r.Name, state, r.Action, r.Family, r.Service, r.Log)
	fmt.Fprintf(out, "    %s [%s] -> %s [%s]\n", r.Source.Zone, strings.Join(r.Source.CIDRs, ", "), r.Destination.Zone, strings.Join(r.Destination.CIDRs, ", "))
}

func listDraft(c *policy.Candidate) ([]byte, error) {
	var doc struct{ Rules []draftRule }
	if json.Unmarshal(c.Canonical(), &doc) != nil {
		return nil, policy.ErrInput
	}
	var out bytes.Buffer
	fmt.Fprintf(&out, "Offline draft %s\nAccess rules in first-match order (%d)\n", c.Revision(), len(doc.Rules))
	for i, r := range doc.Rules {
		r.print(&out, fmt.Sprintf("%d. ", i+1))
	}
	return out.Bytes(), nil
}

func reviewDraft(base, next *policy.Candidate) ([]byte, error) {
	review, err := policy.PreviewPolicyChange(base, next)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	fmt.Fprintf(&out, "Offline intent review. Live access, exposure and session impact are unknown.\nBase %s\nProposed %s\n", review.BaseRevision(), review.CandidateRevision())
	if review.BaseRevision() == review.CandidateRevision() {
		out.WriteString("No policy intent changes.\n")
		return out.Bytes(), nil
	}
	type change struct {
		ID            string
		Before, After json.RawMessage
		BeforeIndex   *int `json:"before_index"`
		AfterIndex    *int `json:"after_index"`
	}
	var diff struct {
		Zones, Services, Rules, Translations []change
		Gateway                              *change `json:"gateway_services"`
		Path                                 *change `json:"management_path"`
	}
	if json.Unmarshal(review.Export(), &diff) != nil {
		return nil, policy.ErrInput
	}
	var invalid bool
	write := func(label string, pos *int, raw json.RawMessage) {
		if string(raw) == "null" {
			return
		}
		if pos != nil {
			var r draftRule
			if json.Unmarshal(raw, &r) != nil {
				invalid = true
				return
			}
			r.print(&out, fmt.Sprintf("  %s at position %d  ", label, *pos+1))
			return
		}
		safe, err := json.Marshal(raw)
		if err != nil {
			invalid = true
			return
		}
		fmt.Fprintf(&out, "  %s  %s\n", label, safe)
	}
	group := func(name string, changes []change) {
		for _, c := range changes {
			action := "Changed"
			switch {
			case string(c.Before) == "null":
				action = "Added"
			case string(c.After) == "null":
				action = "Removed"
			case c.BeforeIndex != nil && c.AfterIndex != nil && bytes.Equal(c.Before, c.After):
				fmt.Fprintf(&out, "\nMoved rule %s from position %d to %d\n", c.ID, *c.BeforeIndex+1, *c.AfterIndex+1)
				write("After", c.AfterIndex, c.After)
				continue
			}
			fmt.Fprintf(&out, "\n%s %s %s\n", action, name, c.ID)
			write("Before", c.BeforeIndex, c.Before)
			write("After", c.AfterIndex, c.After)
		}
	}
	group("zone", diff.Zones)
	group("service", diff.Services)
	group("rule", diff.Rules)
	group("translation", diff.Translations)
	if diff.Gateway != nil {
		out.WriteString("\nChanged gateway services\n")
		var before, after map[string]string
		if json.Unmarshal(diff.Gateway.Before, &before) != nil || json.Unmarshal(diff.Gateway.After, &after) != nil {
			return nil, policy.ErrInput
		}
		// Include empty values on profile addition or removal.
		var keys []string
		for key, value := range before {
			if v, ok := after[key]; !ok || v != value {
				keys = append(keys, key)
			}
		}
		for key := range after {
			if _, ok := before[key]; !ok {
				keys = append(keys, key)
			}
		}
		sort.Strings(keys)
		for _, key := range keys {
			fmt.Fprintf(&out, "  %s", key)
			if v, ok := before[key]; ok {
				fmt.Fprintf(&out, "  Before %q", v)
			}
			if v, ok := after[key]; ok {
				fmt.Fprintf(&out, "  After %q", v)
			}
			out.WriteByte('\n')
		}
	}
	if diff.Path != nil {
		out.WriteString("\nChanged management path\n")
		write("Before", nil, diff.Path.Before)
		write("After", nil, diff.Path.After)
	}
	if invalid {
		return nil, policy.ErrInput
	}
	return out.Bytes(), nil
}
