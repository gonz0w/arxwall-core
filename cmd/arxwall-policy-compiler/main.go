// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/gonz0w/arxwall-core/internal/policycompiler"
)

func run(args []string, in io.Reader, out io.Writer) error {
	if len(args) != 0 {
		return policycompiler.ErrFrame
	}
	return policycompiler.Compile(in, out)
}

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		// A source compiler failure never prints submitted policy or diagnostics.
		fmt.Fprintln(os.Stderr, "fixed policy compilation refused")
		os.Exit(1)
	}
}
