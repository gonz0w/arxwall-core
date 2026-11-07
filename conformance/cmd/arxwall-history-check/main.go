// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/gonz0w/arxwall-conformance/internal/readcheck"
	"io"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	f := flag.NewFlagSet("arxwall-history-check", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	var c readcheck.HistoryFaultConfig
	f.StringVar(&c.Core, "core", "", "absolute Core candidate")
	f.StringVar(&c.Control, "control", "", "absolute CLI candidate")
	f.StringVar(&c.Console, "console", "", "absolute Console candidate")
	f.BoolVar(&c.Disposable, "disposable", false, "explicit disposable native fixture")
	if f.Parse(os.Args[1:]) != nil || f.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "invalid history conformance arguments")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	report, e := readcheck.RunHistoryFaults(ctx, c)
	stop()
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	if json.NewEncoder(os.Stdout).Encode(report) != nil {
		os.Exit(1)
	}
}
