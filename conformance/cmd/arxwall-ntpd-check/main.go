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
	f := flag.NewFlagSet("arxwall-ntpd-check", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	var c readcheck.Config
	var forwarding bool
	f.StringVar(&c.Core, "core", "", "absolute Core executable")
	f.StringVar(&c.Console, "console", "", "absolute Console executable")
	f.StringVar(&c.Control, "control", "", "absolute CLI executable")
	f.BoolVar(&c.Disposable, "disposable", false, "explicit disposable candidate execution")
	f.BoolVar(&c.Native, "native", false, "require OpenBSD 7.9 AMD64 consumer execution")
	f.BoolVar(&forwarding, "forwarding", false, "fixed disposable forwarding checkpoints")
	if f.Parse(os.Args[1:]) != nil || f.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "invalid conformance arguments")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	if forwarding {
		err := readcheck.RunNTPDForwarding(ctx, c, os.Stdin, os.Stdout)
		stop()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	report, err := readcheck.RunNTPDComposition(ctx, c)
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if json.NewEncoder(os.Stdout).Encode(report) != nil {
		os.Exit(1)
	}
}
