// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"io"
	"strings"
	"testing"
)

func TestConsoleForwardingRefusesMissingOrImplicitCandidates(t *testing.T) {
	for _, config := range []Config{{}, {Disposable: true, Core: "relative", Control: "relative", Console: "relative"}} {
		if RunConsoleForwarding(context.Background(), config, strings.NewReader("kill\n"), io.Discard) == nil {
			t.Fatal("implicit Console candidate accepted")
		}
	}
}
