// SPDX-License-Identifier: BSD-3-Clause
// Package commands owns explicit development startup and CLI argument handling.
package commands

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/gonz0w/arxwall-core/internal/management"
	"github.com/gonz0w/arxwall-core/internal/ntpdstatus"
	"github.com/gonz0w/arxwall-core/internal/observation"
	"github.com/gonz0w/arxwall-core/internal/pfhelper"
	"github.com/gonz0w/arxwall-core/internal/pfruleworker"
)

// Core installs no service and makes no implicit credential or directory.
func Core(ctx context.Context, args []string, out, diagnostic io.Writer) int {
	if len(args) == 1 {
		switch args[0] {
		case "serve-planning", "serve-changes", "supervise-planning", "planning-worker", "supervise-changes", "changes-worker":
			return servePlanning(ctx, args[0], out, diagnostic)
		}
	}
	if len(args) == 0 || (args[0] != "init" && args[0] != "serve") {
		fmt.Fprintln(diagnostic, "usage: arxwall-core init --state-dir ABS | serve --development --state-dir ABS --listen IP:port")
		return 2
	}
	flags := flag.NewFlagSet("arxwall-core", flag.ContinueOnError)
	flags.SetOutput(io.Discard) // Never reflect arbitrary arguments into diagnostics.
	directory := flags.String("state-dir", "", "existing private 0700 directory")
	address := flags.String("listen", "127.0.0.1:8181", "literal loopback IP:port")
	development := flags.Bool("development", false, "explicit development-only startup")
	ntpdStatus := flags.Bool("ntpd-status", false, "explicit fixed ntpd synchronization reader")
	pfRules := flags.Bool("pf-rules", false, "explicit fixed foreground PF rule listener")
	pfSocket := flags.String("pf-helper-socket", "", "explicit operator-owned PF read helper socket")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *directory == "" || args[0] == "serve" && !*development {
		fmt.Fprintln(diagnostic, "invalid startup arguments; serve requires --development and --state-dir")
		return 2
	}
	emptyPF := false
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "pf-helper-socket" && *pfSocket == "" {
			emptyPF = true
		}
	})
	if emptyPF {
		fmt.Fprintln(diagnostic, "explicit PF helper socket must not be empty")
		return 2
	}
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		fmt.Fprintln(diagnostic, management.ErrIdentity)
		return 1
	}
	if args[0] == "init" {
		invalid := false
		flags.Visit(func(f *flag.Flag) {
			if f.Name != "state-dir" {
				invalid = true
			}
		})
		if invalid {
			fmt.Fprintln(diagnostic, "init accepts only --state-dir")
			return 2
		}
		if _, err := management.CreateCredential(*directory); err != nil {
			fmt.Fprintln(diagnostic, err)
			return 1
		}
		fmt.Fprintln(out, "Management credential created; existing credentials are never overwritten.")
		return 0
	}
	var cache *observation.Cache
	var err error
	var pfClient *pfhelper.Client
	if *pfSocket != "" {
		pfClient, err = pfhelper.NewClient(*pfSocket)
		if err != nil {
			fmt.Fprintln(diagnostic, err)
			return 1
		}
	}
	var rules *pfruleworker.ListenerClient
	if *pfRules {
		var failure error
		rules, failure = pfruleworker.NewListenerClient()
		if failure != nil {
			fmt.Fprintln(diagnostic, failure)
			return 1
		}
	}
	if *ntpdStatus {
		client, failure := ntpdstatus.NewClient()
		if failure != nil {
			fmt.Fprintln(diagnostic, failure)
			return 1
		}
		cache, err = observation.NewWithNTPD(pfClient, rules, client)
	} else if rules != nil {
		cache, err = observation.NewWithPFRules(pfClient, rules)
	} else if pfClient != nil {
		cache, err = observation.NewWithPF(pfClient)
	} else {
		cache, err = observation.New()
	}

	if err != nil {
		fmt.Fprintln(diagnostic, "observation startup failed")
		return 1
	}
	if err := foregroundCache(ctx, *directory, *address, out, cache); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(diagnostic, err)
		return 1
	}
	return 0
}

func foreground(ctx context.Context, directory, address string, out io.Writer) error {
	cache, err := observation.New()
	if err != nil {
		return errors.New("observation startup failed")
	}
	return foregroundCache(ctx, directory, address, out, cache)
}
func foregroundCache(ctx context.Context, directory, address string, out io.Writer, cache *observation.Cache) error {
	credential, err := management.LoadCredential(directory)
	if err != nil {
		return err
	}
	listener, err := management.Listen(address)
	if err != nil {
		return management.ErrListener
	}
	defer listener.Close()
	server, err := management.NewServer(listener, cache, credential)
	if err != nil {
		return err
	}
	return runForeground(ctx, cache, server, out, "Development API listening on "+listener.Addr().String())
}

func runForeground(ctx context.Context, cache *observation.Cache, server *management.Server, out io.Writer, ready string) error {
	owned, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan error, 2)
	go func() { results <- cache.Run(owned) }()
	go func() { results <- server.Serve(owned) }()
	_, outputErr := fmt.Fprintln(out, ready)
	if outputErr != nil {
		cancel()
	}
	first := <-results
	cancel()
	second := <-results // Both owners finish before the process exits.
	if outputErr != nil {
		return errors.New("startup output failed")
	}
	for _, err := range []error{first, second} {
		if err != nil && !errors.Is(err, context.Canceled) {
			return errors.New("service stopped unexpectedly")
		}
	}
	return ctx.Err()
}
