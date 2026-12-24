//go:build !openbsd || !amd64 || !cgo || !arxwall_commissioned

// SPDX-License-Identifier: BSD-3-Clause
package commands

import (
	"context"
	"fmt"
	"io"
)

func servePlanning(_ context.Context, _ string, _ io.Writer, diagnostic io.Writer) int {
	fmt.Fprintln(diagnostic, "planning startup requires the commissioned OpenBSD package")
	return 2
}
