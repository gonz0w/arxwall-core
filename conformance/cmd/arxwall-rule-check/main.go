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
	f := flag.NewFlagSet("arxwall-rule-check", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	var c readcheck.RuleConfig
	f.StringVar(&c.Core, "core", "", "absolute fixed-fixture Core executable")
	f.StringVar(&c.Control, "control", "", "absolute CLI executable")
	f.StringVar(&c.Console, "console", "", "absolute Console executable")
	f.BoolVar(&c.Disposable, "disposable", false, "explicit disposable root controller")
	if f.Parse(os.Args[1:]) != nil || f.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "invalid rule conformance arguments")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	report, e := readcheck.RunRules(ctx, c)
	stop()
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	if json.NewEncoder(os.Stdout).Encode(report) != nil {
		os.Exit(1)
	}
}
