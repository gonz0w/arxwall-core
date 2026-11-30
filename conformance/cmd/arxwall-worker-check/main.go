// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/gonz0w/arxwall-conformance/internal/readcheck"
)

func main() {
	f := flag.NewFlagSet("arxwall-worker-check", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	disposable := f.Bool("disposable", false, "explicit root disposable fixed worker fixture")
	if f.Parse(os.Args[1:]) != nil || f.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "invalid worker conformance arguments")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	report, e := readcheck.RunWorkerFailures(ctx, *disposable)
	stop()
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	if json.NewEncoder(os.Stdout).Encode(report) != nil {
		os.Exit(1)
	}
}
