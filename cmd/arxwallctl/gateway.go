// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/gonz0w/arxwall-core/internal/gateway"
)

func gatewayCommand(args []string, in io.Reader, out, diag io.Writer) int {
	if len(args) != 1 || args[0] != "defaults" && args[0] != "review" {
		fmt.Fprintln(diag, "usage: arxwallctl gateway defaults | arxwallctl gateway review")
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
