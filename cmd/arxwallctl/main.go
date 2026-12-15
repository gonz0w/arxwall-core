// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/gonz0w/arxwall-core/internal/commands"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "gateway" {
		os.Exit(gatewayCommand(os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == "draft" {
		os.Exit(draft(os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := commands.Control(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
