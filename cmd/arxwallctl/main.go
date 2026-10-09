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
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := commands.Control(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
