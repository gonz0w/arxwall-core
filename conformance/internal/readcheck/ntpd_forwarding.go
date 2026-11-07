// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
)

var ntpdForwardingChecks = map[string][]string{
	"ready":     {"native-reader-api-cli-console-parity", "admission-and-mixed-cohort-complete"},
	"killed":    {"owned-reader-pause-timeout-and-resume", "owned-reader-sigkill-reaped", "same-core-stale-native-error-api-cli-console", "retained-endpoint-restart-refused"},
	"recovered": {"exact-dead-endpoint-reconciled", "same-image-reader-restarted", "same-core-fresh-api-cli-console"},
	"stopped":   {"core-restart-empty-cache-and-expiry", "restored-native-predicate", "all-fourteen-composition-groups", "owned-products-endpoint-state-cleanup"},
}

// ntpdForwardingControl orders only fixed fixture transitions. No native target,
// PID or product lifecycle operation can be supplied through this channel.
type ntpdForwardingControl struct {
	reader *bufio.Scanner
	output io.Writer
	next   int
}

func (c *ntpdForwardingControl) checkpoint(ctx context.Context, stage string) error {
	stages := []string{"ready", "killed", "recovered"}
	commands := []string{"kill", "restart", "stop"}
	if c.next >= len(stages) || stage != stages[c.next] {
		return errContract
	}
	if json.NewEncoder(c.output).Encode(CoreForwardingReceipt{1, stage, ntpdForwardingChecks[stage]}) != nil {
		return errContract
	}
	if forwardingCommand(ctx, c.reader, commands[c.next]) != nil {
		return errContract
	}
	c.next++
	return nil
}

// RunNTPDForwarding retains the complete independent composition. The host
// inserts established/fresh peer traffic at the three fixed checkpoints; the
// final frame contains the actual complete composition result after cleanup.
func RunNTPDForwarding(ctx context.Context, config Config, input io.Reader, output io.Writer) error {
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 32), 64)
	control := ntpdForwardingControl{reader: scanner, output: output}
	report, e := runNTPDComposition(ctx, config, control.checkpoint)
	if e != nil {
		return e
	}
	if control.next != 3 {
		return errContract
	}
	return json.NewEncoder(output).Encode(struct {
		CoreForwardingReceipt
		Composition NTPDReport `json:"composition"`
	}{CoreForwardingReceipt{1, "stopped", ntpdForwardingChecks["stopped"]}, report})
}
