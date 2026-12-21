// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/gonz0w/arxwall-core/internal/gateway"
	"github.com/gonz0w/arxwall-core/internal/management"
)

func gatewayCommand(args []string, in io.Reader, out, diag io.Writer) int {
	if len(args) == 2 && args[0] == "selected" {
		return selectedService(args[1], in, out, diag)
	}
	if len(args) != 1 || args[0] != "defaults" && args[0] != "review" && args[0] != "compile" {
		fmt.Fprintln(diag, "usage: arxwallctl gateway defaults|review|compile or gateway selected dhcpd|unbound|rad|bundle")
		return 2
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	if args[0] == "defaults" {
		if enc.Encode(gateway.Defaults()) != nil {
			return 1
		}
		return 0
	}
	data, e := io.ReadAll(io.LimitReader(in, gateway.Limit+1))
	if e != nil {
		fmt.Fprintln(diag, "cannot read gateway draft")
		return 1
	}
	if args[0] == "compile" {
		b, err := gateway.Compile(data)
		if err != nil {
			fmt.Fprintln(diag, err)
			if err == gateway.ErrDraft {
				return 2
			}
			return 1
		}
		if enc.Encode(b) != nil {
			return 1
		}
		return 0
	}
	r, e := gateway.Review(data)
	if e != nil {
		fmt.Fprintln(diag, e)
		return 2
	}
	if enc.Encode(r) != nil || len(r.Errors) > 0 {
		return 1
	}
	return 0
}

func selectedService(name string, in io.Reader, out, diag io.Writer) int {
	switch name {
	case "dhcpd", "unbound", "rad", "bundle":
	default:
		return 2
	}
	raw, e := io.ReadAll(io.LimitReader(in, (256<<10)+1))
	if e != nil {
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	b, e := management.SelectedGateway(ctx, raw)
	if e != nil {
		fmt.Fprintln(diag, "Cannot verify an idle guardian with this confirmed gateway policy.")
		return 1
	}
	if name == "bundle" {
		if json.NewEncoder(out).Encode(b) != nil {
			return 1
		}
		return 0
	}
	body := map[string]string{"dhcpd": b.DHCPD, "unbound": b.Unbound, "rad": b.RAD}[name]
	if body == "" {
		fmt.Fprintln(diag, "Service is disabled.")
		return 1
	}
	if _, e = io.WriteString(out, body); e != nil {
		return 1
	}
	return 0
}
