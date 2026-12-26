// SPDX-License-Identifier: BSD-3-Clause
package commands

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"

	"github.com/gonz0w/arxwall-core/internal/management"
)

// Control outputs one original JSON response. Selectors precede the operation.
func Control(ctx context.Context, args []string, out, diagnostic io.Writer) int {
	flags := flag.NewFlagSet("arxwallctl", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	directory := flags.String("state-dir", "", "private credential directory")
	endpoint := flags.String("endpoint", "127.0.0.1:8181", "literal loopback IP:port")
	authority := flags.String("authority", "", "Core listener authority for SSH tunnels")
	generation := flags.String("generation", "", "exact generation")
	cursor := flags.String("cursor", "", "exact page cursor")
	limit := flags.String("limit", "", "page limit 1-500")
	iface := flags.String("interface", "", "cached interface name for history")
	if flags.Parse(args) != nil || flags.NArg() != 1 || *directory == "" {
		fmt.Fprintln(diagnostic, "usage: arxwallctl --state-dir ABS [--endpoint IP:port] [selectors] status|current|interfaces|counters|routes|pf|pf-rules|history|services|service-checks|service-readiness|refresh\n       arxwallctl draft --help\n       arxwallctl gateway defaults|review|compile")
		return 2
	}
	query := url.Values{}
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "generation":
			query.Set(f.Name, *generation)
		case "cursor":
			query.Set(f.Name, *cursor)
		case "limit":
			query.Set(f.Name, *limit)
		case "interface":
			query.Set(f.Name, *iface)
		}
	})
	client, err := management.NewClient(*directory, *endpoint, *authority)
	if err != nil {
		fmt.Fprintln(diagnostic, err)
		return 1
	}
	response, err := client.Request(ctx, flags.Arg(0), query)
	if err != nil && !errors.Is(err, management.ErrAPI) {
		fmt.Fprintln(diagnostic, err)
		return 1
	}
	if _, writeErr := out.Write(response.Body); writeErr != nil {
		fmt.Fprintln(diagnostic, "management output failed")
		return 1
	}
	if err != nil {
		fmt.Fprintln(diagnostic, management.ErrAPI)
		return 1
	}
	return 0
}
