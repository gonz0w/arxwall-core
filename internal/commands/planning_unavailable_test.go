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
	var out, diag bytes.Buffer
	if code := Core(context.Background(), []string{"serve-planning"}, &out, &diag); code != 2 || out.Len() != 0 || !strings.Contains(diag.String(), "commissioned OpenBSD package") {
		t.Fatal("ordinary startup exposed the planning service")
	}
}
