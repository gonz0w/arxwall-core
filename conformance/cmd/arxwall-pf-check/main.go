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
	f := flag.NewFlagSet("arxwall-pf-check", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	var c readcheck.PFConfig
	var mode, path string
	f.StringVar(&c.Core, "core", "", "absolute Core executable")
	f.StringVar(&c.Control, "control", "", "absolute CLI executable")
	f.StringVar(&c.Console, "console", "", "absolute Console executable")
	f.StringVar(&c.Launcher, "launcher", "", "absolute disposable helper launcher")
	f.BoolVar(&c.Disposable, "disposable", false, "disposable root controller")
	f.BoolVar(&c.ResourcePilot, "resource-pilot", false, "five-minute owned smoke-fixture resource experiment")
	f.StringVar(&mode, "helper-request", "", "fixed unprivileged helper probe")
	f.StringVar(&path, "socket", "", "owned helper socket")
	if f.Parse(os.Args[1:]) != nil || f.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "invalid PF conformance arguments")
		os.Exit(2)
	}
	if mode != "" {
		if e := readcheck.PFRequest(path, mode); e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	report, e := readcheck.RunPF(ctx, c)
	stop()
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	if json.NewEncoder(os.Stdout).Encode(report) != nil {
		os.Exit(1)
	}
}
