// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"flag"
	"fmt"
	"github.com/gonz0w/arxwall-conformance/internal/readcheck"
	"io"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	f := flag.NewFlagSet("arxwall-forwarding-pf-check", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	c := readcheck.PFConfig{}
	f.StringVar(&c.Core, "core", "", "absolute Core executable")
	f.StringVar(&c.Launcher, "launcher", "", "absolute reviewed disposable helper launcher")
	f.StringVar(&c.Control, "control", "", "absolute CLI executable")
	f.BoolVar(&c.Disposable, "disposable", false, "explicit disposable candidate execution")
	if f.Parse(os.Args[1:]) != nil || f.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "invalid conformance arguments")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := readcheck.RunPFForwarding(ctx, c, os.Stdin, os.Stdout)
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, "PF helper forwarding control assertion failed")
		os.Exit(1)
	}
}
