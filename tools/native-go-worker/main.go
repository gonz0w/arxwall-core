// SPDX-License-Identifier: BSD-3-Clause

// Disposable fixed Go/CGo worker entry, not an installed service or public CLI.
package main

import (
	"os"

	"github.com/gonz0w/arxwall-core/internal/pfruleworker"
)

func main() {
	// The native C launcher strips inherited state before Go runtime startup.
	// This entry accepts no caller-selected options or environment.
	if len(os.Args) != 1 || !cleanEnvironment(os.Environ()) {
		os.Exit(71)
	}
	data, err := pfruleworker.CollectOneShot()
	if err != nil {
		os.Exit(71)
	}
	if count, err := os.Stdout.Write(data); err != nil || count != len(data) {
		os.Exit(71)
	}
}

func cleanEnvironment(values []string) bool {
	return len(values) == 2 && values[0] == "LANG=C" && values[1] == "LC_ALL=C"
}
