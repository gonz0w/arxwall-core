// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"bufio"
	"context"
	"io"
	"strings"
	"testing"
)

func TestForwardingControlRefusesSkippedRepeatedAndOversizedCommands(t *testing.T) {
	for _, input := range []string{"restart\n", "kill-now\n", "", "kill " + strings.Repeat("x", 100) + "\n"} {
		scanner := bufio.NewScanner(strings.NewReader(input))
		scanner.Buffer(make([]byte, 32), 64)
		if forwardingCommand(context.Background(), scanner, "kill") == nil {
			t.Fatal("accepted invalid fault command")
		}
	}
	scanner := bufio.NewScanner(strings.NewReader("kill\nkill\n"))
	if forwardingCommand(context.Background(), scanner, "kill") != nil || forwardingCommand(context.Background(), scanner, "restart") == nil {
		t.Fatal("accepted repeated kill instead of recovery")
	}
}
func TestCoreForwardingRefusesImplicitCandidates(t *testing.T) {
	for _, config := range []Config{{}, {Disposable: true, Core: "relative", Control: "relative"}} {
		if RunCoreForwarding(context.Background(), config, strings.NewReader("kill\n"), io.Discard) == nil {
			t.Fatal("implicit candidate accepted")
		}
	}
}
