// SPDX-License-Identifier: BSD-3-Clause
package command

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/gonz0w/arxwall-console/internal/backend"
	"github.com/gonz0w/arxwall-console/internal/console"
	"github.com/gonz0w/arxwall-console/internal/privatefile"
)

func Run(ctx context.Context, args []string, out, diagnostic io.Writer) int {
	if len(args) == 0 || args[0] != "init" && args[0] != "serve" {
		fmt.Fprintln(diagnostic, "usage: arxwall-console init --state-dir ABS | serve --development --state-dir ABS --core-state-dir ABS")
		return 2
	}
	flags := flag.NewFlagSet("arxwall-console", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	directory := flags.String("state-dir", "", "existing private Console directory")
	coreDirectory := flags.String("core-state-dir", "", "existing private Core credential directory")
	endpoint := flags.String("core-endpoint", "127.0.0.1:8181", "Core loopback IP:port")
	authority := flags.String("core-authority", "", "Core Host for SSH tunnels")
	address := flags.String("listen", "127.0.0.1:8191", "Console loopback IP:port")
	changes := flags.Bool("firewall-changes", false, "use separate operator and change credentials")
	verifier := flags.String("lan-verifier", "", "expected direct LAN HTTPS authority")
	development := flags.Bool("development", false, "explicit loopback development HTTP")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *directory == "" || args[0] == "serve" && (!*development || *coreDirectory == "") {
		fmt.Fprintln(diagnostic, "invalid startup arguments; serve requires --development, --state-dir and --core-state-dir")
		return 2
	}
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		fmt.Fprintln(diagnostic, console.ErrStartup)
		return 1
	}
	if args[0] == "init" {
		invalid := false
		flags.Visit(func(f *flag.Flag) {
			if f.Name != "state-dir" && f.Name != "firewall-changes" {
				invalid = true
			}
		})
		if invalid {
			fmt.Fprintln(diagnostic, "init accepts only --state-dir")
			return 2
		}
		create := privatefile.Create
		name := "console.token"
		if *changes {
			create = privatefile.CreateOperator
			name = "operator.token"
		}
		if err := create(*directory); err != nil {
			fmt.Fprintln(diagnostic, err)
			return 1
		}
		fmt.Fprintln(out, "Private Console credential created; read "+name+" locally to sign in.")
		return 0
	}
	client, err := backend.New(*coreDirectory, *endpoint, *authority)
	if err != nil {
		fmt.Fprintln(diagnostic, err)
		return 1
	}
	if *changes != (*verifier != "") || *changes && client.EnableChanges(*coreDirectory, *verifier) != nil {
		fmt.Fprintln(diagnostic, "Firewall changes require an independent changes.token and --lan-verifier IP or IP:port")
		return 2
	}
	listener, err := console.Listen(*address)
	if err != nil {
		fmt.Fprintln(diagnostic, console.ErrStartup)
		return 1
	}
	defer listener.Close()
	server, err := console.New(listener, client, *directory)
	if err != nil {
		fmt.Fprintln(diagnostic, err)
		return 1
	}
	if _, err = fmt.Fprintln(out, "Development Console listening on "+listener.Addr().String()); err != nil {
		fmt.Fprintln(diagnostic, "Console startup output failed")
		return 1
	}
	if err = server.Serve(ctx); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(diagnostic, "Console stopped unexpectedly")
		return 1
	}
	return 0
}
