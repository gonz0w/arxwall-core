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
	return nil
}
