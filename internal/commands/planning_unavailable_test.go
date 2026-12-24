//go:build !openbsd || !amd64 || !cgo || !arxwall_commissioned

// SPDX-License-Identifier: BSD-3-Clause
package commands

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestPlanningUnavailableWithoutCommissionedBuild(t *testing.T) {
	for _, mode := range []string{"serve-planning", "serve-changes", "supervise-planning", "planning-worker", "supervise-changes", "changes-worker"} {
		var out, diag bytes.Buffer
		if code := Core(context.Background(), []string{mode}, &out, &diag); code != 2 || out.Len() != 0 || !strings.Contains(diag.String(), "commissioned OpenBSD package") {
			t.Fatalf("ordinary startup exposed %s", mode)
		}
	}
}
