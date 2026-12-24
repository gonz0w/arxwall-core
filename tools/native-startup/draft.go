// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// Exercise the actual CLI before any Core state or credentials exist.
// This independent synthetic policy cannot specify a native command.
func qualifyDraft(control string) error {
	const base = `{
		"version":1,"profile":"openbsd-7.9-routed-static-v1",
		"zones":[{"id":"lan","name":"LAN","scope":"local","interfaces":["em1"],"networks":["192.0.2.0/24"]},
		         {"id":"wan","name":"Transit","scope":"transit","interfaces":["em0"],"networks":["198.51.100.0/24"]}],
		"services":[{"id":"web","name":"Web","protocol":"tcp","ports":[{"first":443,"last":443}],"icmp_types":[]}],
		"rules":[],"translations":[],
		"management_path":{"zone_id":"lan","family":"ipv4","source_cidrs":["192.0.2.10/32"],
		                   "destination_address":"192.0.2.1","destination_port":443,"transport_profile":"fresh-authenticated-path-v1"}
	}`
	const rule = `{"id":"block","name":"Restricted","enabled":true,"action":"deny","family":"ipv4",
		"source":{"zone_id":"lan","cidrs":["192.0.2.0/24"]},"destination":{"zone_id":"wan","cidrs":["0.0.0.0/0"]},
		"service_id":"web","log":"none"}`
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	run := func(input string, args ...string) (string, error) {
		cmd := exec.CommandContext(ctx, control, append([]string{"draft"}, args...)...)
		cmd.Stdin = strings.NewReader(input)
		var out bytes.Buffer
		cmd.Stdout = &out
		err := cmd.Run()
		return out.String(), err
	}
	added, err := run(base+rule, "add")
	if err != nil {
		return failure
	}
	list, err := run(added, "list")
	if err != nil || !strings.Contains(list, "1. block") || !strings.Contains(list, "enabled deny ipv4") {
		return failure
	}
	disabled, err := run(added, "disable", "block")
	if err != nil {
		return failure
	}
	diff, err := run(added+disabled, "review")
	if err != nil || !strings.Contains(diff, "Changed rule block") || !strings.Contains(diff, "disabled deny ipv4") {
		return failure
	}
	if out, err := run(added+rule, "add"); err == nil || out != "" || ctx.Err() != nil {
		return failure
	}
	fmt.Println("PASS offline-draft-edit-review-refusal")

	const incoming = `"rules":[{"id":"public","name":"Published","enabled":true,"action":"allow","family":"ipv4",
 "source":{"zone_id":"wan","cidrs":["203.0.113.0/24"]},"destination":{"zone_id":"lan","cidrs":["192.0.2.20/32"]},
 "service_id":"web","log":"none"}],"translations":[{"id":"via-wan","kind":"publish-ipv4","ingress_zone_id":"wan",
 "external_address":"198.51.100.1","external_port":8443,"protocol":"tcp","target_zone_id":"lan",
 "target_address":"192.0.2.20","target_port":443,"access_rule_id":"public"}]`
	const facts = `{"version":1,"profile":"declared-static-publication-v1","routing_domain":0,"management_zone_id":"lan",
 "interfaces":[{"name":"em1","index":2,"addresses":["192.0.2.1/24"]},{"name":"em0","index":1,"addresses":["198.51.100.1/24"]}],
 "routes":[{"prefix":"0.0.0.0/0","interface":"em0"},{"prefix":"192.0.2.0/24","interface":"em1"}],
 "protected_prefixes":["203.0.113.128/25"],"additional_gateway_addresses":[],"listeners":[]}`
	published := strings.Replace(base, `"rules":[],"translations":[]`, incoming, 1)
	preview, err := run(published+facts, "exposure")
	if err != nil || !strings.Contains(preview, "tcp wan 198.51.100.1:8443 -> lan 192.0.2.20:443") ||
		!strings.Contains(preview, "Allow rule public\n") || !strings.Contains(preview, "Sources after exclusions [203.0.113.0/25]") {
		return fmt.Errorf("offline publication preview failed")
	}
	conflict := strings.Replace(facts, `"listeners":[]`, `"listeners":[{"address":"198.51.100.1","protocol":"tcp","port":8443}]`, 1)
	if out, err := run(published+conflict, "exposure"); err == nil || out != "" || ctx.Err() != nil {
		return fmt.Errorf("conflicting publication was not refused cleanly")
	}
	fmt.Println("PASS offline-exposure-and-listener-conflict")

	const flow = `{"from":"lan","source":"192.0.2.25","to":"wan","destination":"203.0.113.10","protocol":"tcp","port":443}`
	exception := strings.NewReplacer(`"block"`, `"exception"`, `"deny"`, `"allow"`,
		`"192.0.2.0/24"`, `"192.0.2.25/32"`, `"0.0.0.0/0"`, `"203.0.113.10/32"`).Replace(rule)
	ordered, err := run(added+exception, "add", "before", "block")
	if err != nil {
		return fmt.Errorf("access fixture edit failed")
	}
	allowed, err := run(ordered+facts+flow, "access")
	if err != nil || !strings.Contains(allowed, "ALLOW by rule 1 exception ") || !strings.Contains(allowed, "Later match 2 block ") {
		return fmt.Errorf("first match access check failed")
	}
	denied, err := run(added+facts+flow, "access")
	if err != nil || !strings.Contains(denied, "DENY by rule 1 block ") {
		return fmt.Errorf("explicit denial check failed")
	}
	unmatched, err := run(disabled+facts+flow, "access")
	if err != nil || !strings.Contains(unmatched, "DENY by default") {
		return fmt.Errorf("default denial check failed")
	}
	if out, err := run(ordered+facts+strings.Replace(flow, "203.0.113.10", "203.0.113.200", 1), "access"); err == nil || out != "" || ctx.Err() != nil {
		return fmt.Errorf("excluded path produced a verdict or timed out")
	}
	fmt.Println("PASS offline-access-order-default-and-refusal")
	return nil
}
